# 服务器防火墙：定位、能力状态与运维手册

- 状态：已按 ADR-0006 转换（2026-11-19），Linux 数据面为主线
- 相关：`docs/adr/0006-server-firewall.md`、`AI_CONTEXT.md` §1、`docs/policy-engine.md`、`docs/management-api.md`、`docs/linux-agent.md`
- 原则：本文只写**能指到代码与测试**的结论；未闭环的能力在 §4 明写"未闭环"，不借用"规划中"含糊过去

## 1. 定位差异：终端防火墙 vs 服务器防火墙

终端防火墙保护"用户正在用的机器"：策略跟着人走，进程/用户维度重要，交互式放行可接受。
服务器防火墙保护"机器自己承载的服务"：无人值守、远程管理、公网暴露，任何一次错误下发都
可能让运维失去这台机器。两者的判据因此不同：

| 维度 | 服务器侧要求 | 本项目落点 |
| --- | --- | --- |
| 无人值守 | 开机即生效、失败不留半套、断电可恢复 | 原子下发 + 武装回滚（既有，`internal/platform`、`internal/agent/linux`） |
| 远程安全 | 管理口默认拒绝、变更不得锁死管理通道 | **S1**：声明式管理通道 + 双保险预检（本文 §2.2） |
| 暴露面 | 以"服务"建模，默认拒绝、显式放行 | **S2**：服务目录 + 暴露面接口（本文 §2.1） |
| 抗滥用 | 单源限速、并发上限、扫描/暴破自动封禁 | **S3**：内核超时集合封禁（本文 §2.3） |
| 可观测 | 命中计数、连接表、外送 | 计数与 `/metrics` 已有；syslog/CEF 外送**未闭环** |
| 合规 | 审计链、变更留痕 | 已有（哈希链 + 审计前置行） |
| 高可用 | 双机热备 / 漂移检测 | 漂移检测已有；热备**未具备** |

结论：本仓库是一个**服务器主机防火墙**（保护本机服务），不是边界网关。转发/NAT 不在本轮
范围，`forward` 链继续无条件 `drop`。

## 2. 本轮落地的三件事

### 2.1 S2：服务目录（`spec.services`）

服务器运维按服务思考，不按五元组思考。策略可以直接声明暴露面：

```json
{
  "spec": {
    "defaultAction": "deny",
    "services": [
      {"name": "ssh",     "priority": 100, "protocol": "tcp", "port": "22",
       "allowFrom": ["10.20.0.0/16"], "log": true},
      {"name": "https",   "priority": 110, "protocol": "tcp", "port": "443",
       "allowFrom": ["any"]},
      {"name": "console", "priority": 120, "protocol": "tcp", "port": "8443",
       "allowFrom": ["10.20.0.0/16"]}
    ]
  }
}
```

- 每个 `allowFrom` 展开为一条普通入向 allow 规则（id `svc-<name>`，多来源追加 `-1/-2`），
  参与 L2 冲突/冗余与 L3 抽样，不是旁路；
- `allowFrom` 必填，`"any"` 必须显式写出；
- 目录条目进入编译产物的 `services` 字段（供 `serverfw compile` 与运维视图展示），
  但不参与 `SemanticFingerprint`——指纹只描述报文判定；
- 已确认版本的目录可通过 `GET /api/v1/exposure` 读取，草稿不会出现。

示例：`examples/server-web.json`（CI 发布门禁会 preflight 它）。

### 2.2 S1：管理通道自锁防护（双保险）

**静态一半**：策略声明操作员用来修复主机的通道：

```json
{"management": [
  {"name": "ssh",     "protocol": "tcp", "port": "22",   "source": "10.20.0.0/16"},
  {"name": "console", "protocol": "tcp", "port": "8443", "source": "10.20.0.0/16"}
]}
```

L2 以与两个数据面相同的首命中顺序模拟"从声明来源到声明端口"的单个报文；如果落点是
deny 或默认动作，返回 `semantics.management_lockout` 并阻断编译。这发生在任何主机被
触碰之前，比探针早一个阶段。

**运行时一半**：以 `-local-agent` 运行时（面板与被过滤主机是同一台），管理面把自己
监听的端口交给 `policy.CheckListenerPorts`；候选策略没有任何入向 allow 覆盖该端口，
或更早存在一条无条件 deny，`POST /policies/{id}/apply` 返回
`423 management.lockout_risk`，策略状态仍是 `dry_run_ok`，规则集未变。

**为什么还需要探针**：静态检查只证明"声明/已知端口可达"，运行时探针（
`-probe-url`，强制）证明"新规则集下管理面真的还能被外部访问"。两者都保留，顺序是
静态 → 武装回滚 → 加载 → 探针 → 确认；任何一步失败都落在"回滚仍武装"或"根本没加载"。

### 2.3 S3：暴破封禁（内核超时集合）

防护档新增 `bruteForce`（主机级，不是策略级——"这台机器盯 ssh"是机器的属性）：

```json
{"enabled": true, "ports": [22], "attemptsPerMinute": 6,
 "banSeconds": 3600, "maxEntries": 65536}
```

Linux 渲染为动态 timeout 集合 `cg_ban4` + 每源 meter，见
[`docs/linux-agent.md` §4.4.1](linux-agent.md)。要点：

- 命中阈值后 `update @cg_ban4 { ip saddr }` 并立即丢弃该包；超时由内核解除；
- `size` 有上限，伪造源不能打满内核内存；
- 只作用于 input，且排在 `ct state established` 之前；
- 开关与阈值修改走 `PUT /api/v1/hardening`，审计记录 `bruteForce` 与 `disabled` 清单。

**已知语义边界**：检测按**每源新连接**计数，覆盖"高频重连"型暴破与端口扫描；单个已建立
连接内连续尝试多个口令（例如交互式 SSH 会话里的多次认证）不会被这条规则计数，需要应用层
日志（sshd / auditd）联动才能封禁，本轮未实现。不要把 `ports` 设成承载大量合法并发短连接
的服务端口，否则正常客户端会被封。

**顺手修复的真实缺陷**：此前 `/api/v1/hardening` 可编辑、可审计、可展示，但 Linux agent
始终用 `Render()` 的默认档渲染，**开关从未到达数据面**。本轮接上 provider，
`TestPrepareRendersTheHardeningProfileInForce` 钉住它。

### 2.4 流量型攻击与畸形包

除暴破封禁外，防护档还渲染：SYN 200/s、ICMP echo 100/s、每源 UDP 200/s、80/443 每源
新建 30/s、每源并发 200，以及空 TCP 标志 / FIN+SYN 丢弃。这些都是**主机侧削弱**，
不能替代云清洗或 IPS；SYN Cookies、conntrack 上限等内核参数仍未接管（见 §4 S5）。

## 2.5 23 项检查单与可视化

需求里的 23 项被做成机器可评估的基线：`GET /api/v1/baseline` 返回每项状态、证据和
整改动作，运维视图“安全基线（23 项）”卡按五类分组展示。IPS/WAF/AV/应用识别/HA/GeoIP
标为 `external`，不会被伪装成已落实。逐项映射见
[`docs/security-baseline.md`](security-baseline.md)；0 命中规则审计见
`GET /api/v1/rules/audit`。

## 3. 运维路径

### 3.1 一台服务器上线

```bash
# 1. 写策略（服务目录 + 管理通道 + 必要的出向规则）
serverfw preflight -f server-web.json            # L1 → L2 → L3
serverfw compile   -f server-web.json -target linux -o server-web.json.compiled

# 2. 在主机上做 L4：真实内核解析器预检，不改运行时
serverfw preflight -f server-web.json -l4

# 3. 通过管理面 dry-run → apply（CLI 的 apply 只能 --dry-run）
```

管理面顺序：`validate` → `dry-run`（逐目标 Agent，L4）→ `apply`（逐 Agent 六步）。
任何 Agent 拒绝都会保留回滚武装；多机部分成功后默认自动回滚已成功的主机。

### 3.2 上线后核对暴露面

```bash
curl -s -H "Authorization: Bearer $TOKEN" https://console:8443/api/v1/exposure | jq
```

返回每台主机**已确认版本**的服务、端口与来源，以及 `summary.anySource`（对任意来源开放
的服务数）。运维视图首页的"服务暴露面"卡片来源相同；`anySource > 0` 会同时出现在告警条。

### 3.3 暴破封禁调参

```bash
curl -s -X PUT https://console:8443/api/v1/hardening \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"invalidDrop":true,"synRatePerSecond":200,"synBurst":400,
       "sourceRatePerSecond":50,"sourceBurst":100,"sourceMaxConns":200,
       "bruteForce":{"enabled":true,"ports":[22,3389],
                     "attemptsPerMinute":5,"banSeconds":7200,"maxEntries":65536}}'
```

变更在**下一次**候选渲染时生效：L4 预检与 `PrepareSafeApply` 走同一条渲染路径；
如果在 dry-run 与 apply 之间又改了防护档，apply 会按 prepare 时刻的档重新渲染并再次
`nft --check`，不会被旧预检结果掩盖。查看当前值：
`GET /api/v1/hardening`；查看被封源（Linux）：
`nft list set inet cg cg_ban4`。

## 4. 能力状态（S1-S6）

| # | 能力 | 状态 | 证据 / 说明 |
| --- | --- | --- | --- |
| S1 | 防自锁 | **已实现（静态 + 运行时）** | `TestDeclaredManagementChannelMustStayReachable`、`TestListenerPortGuard`、`TestApplyRefusesListenerLockout`；外部探针仍强制 |
| S2 | 服务目录 | **已实现** | `TestCatalogExpandsIntoInboundAllowRules`、`TestExposureReportsConfirmedServiceCatalog`、`examples/server-web.json` |
| S3 | 暴破封禁 | **已实现（Linux）；WFP 未实现** | 渲染：`TestRenderEmitsTimedBruteForceBan`；接线：`TestPrepareRendersTheHardeningProfileInForce`。**本机为 Windows，未执行 `nft -c`**，L4 证据需在 Linux 目标机补 |
| S4 | 转发/网关 + NAT | **未闭环（按 ADR 暂缓）** | `forward` 链仍无条件 drop；没有 NAT 模型 |
| S5 | 内核参数基线（somaxconn、conntrack 上限） | **未闭环** | 当前只渲染数据面规则，不读也不写 sysctl |
| S6 | syslog/CEF 外送 + 本地轮转 | **部分（外送已实现）** | `-syslog` 外送 RFC5424/CEF（UDP/TCP/TLS 1.3，`internal/audit/syslog`）；本地留存/轮转由 SIEM 负责，审计哈希链不能删行 |

### Docker / loopback 共存

Linux 渲染器默认 `forward` 链 `policy drop`，这是安全的默认值，但会盖住 Docker
已发布端口的 NAT/forward。Docker 主机必须显式开启：

```bash
serverfw serve ... -docker-forward -allow-loopback
```

- `-docker-forward` 只对 `docker0`/`br-*` 的 IPv4 流量放行；Docker 自己的
  `ip filter`/`DOCKER-USER` 规则仍然生效，非 Docker 的 forward 流量继续被丢弃。
- `-allow-loopback` 放行 `lo` 双向流量，避免本地控制面板、`systemd-resolved` 和
  环回 probe 被默认拒绝切断；它不应用于不需要本地服务的严格主机。
- 这两个是**主机级**开关，不进入策略指纹；dry-run 的脚本 checksum 会反映它们。
- 本地 agent 的 rollback timer 需要 `systemd-run` 创建系统级 transient unit；以
  `User=crossguard` 运行会失败，单机 apply 部署需 root + 最小 capability（或等价的
  systemd 授权）。

### 4.1 Windows/WFP 的位置

ADR-0006 的两条决定需要一起读：**Linux 优先**（服务器能力先在 nftables 落地）与
**Windows 保留为一等目标**（每条策略仍必须给出 WFP 编译结果或显式拒绝）。本轮的处理：

- 策略语义（服务目录、管理通道、规则）在两侧都编译，L3 矩阵照旧比对，不存在"Windows 跳过"；
- 服务器**主机保护**（暴破封禁、未来的内核基线）只有 Linux 数据面实现；WFP 不渲染、
  不假装生效，差异记录在本表与 `docs/management-api.md` §8；
- 把 WFP 标为"服务器能力实验性目标"，而不是删除：策略可移植性仍是 G3 的承诺。

**Windows 过滤现状（A 路线）**：新增用户态 WFP 后端（`internal/agent/windows/wfp_*.go`），
通过 `fwpuclnt.dll` 的引擎/事务/FilterAdd 实现入向与出向的 allow/block、默认动作和
快照回滚，不需要自研驱动或签名，但需要管理员权限。它**没有**每规则计数、洪泛限速与
暴破封禁；这些仍只在 Linux nftables 上。详细边界与未验证项见
[`docs/windows-dataplane.md`](windows-dataplane.md)。内核 callout 驱动（B 路线）仍是
Phase 1，过滤器 IOCTL 尚未定义。

### 4.2 演示数据源

ADR-0006 要求"计数器文件、nft 桩、合成事件只能通过 `-demo` 开启"。核对当前代码：
生产路径里**不存在**这些合成源——流量来自 `/proc/net/dev` 与 `nft -j list`，统计来自
agent 实报，审计来自真实请求；缺数据时接口返回错误/缺省说明，不编造 0（见
`docs/management-api.md` 的流量一节）。因此本轮不需要新增 `-demo` 开关；
**若将来加入任何合成源，必须默认关闭并只在 `-demo` 下启用**，这条写在这里是为了防止
"先加进来再补开关"。

## 5. 验收命令

```bash
serverfw preflight -f examples/server-web.json     # 服务目录 + 管理通道
serverfw validate  -f server-web.json -target all  # 两侧可表达性
go test ./internal/policy/ ./internal/compiler/ ./internal/semantic/
go test ./internal/agent/linux/ ./internal/api/
go test ./internal/compliance/ ./internal/audit/syslog/   # 23 项基线与外送格式

# 变更前备份（校验审计链后再写）
serverfw backup -data-dir /var/lib/crossguard -o /backup/cg-$(date +%F).json
serverfw audit-seal -data-dir /var/lib/crossguard   # 仅旧数据目录迁移一次
```

管理面侧：`GET /api/v1/baseline`（23 项状态/证据/整改）、`GET /api/v1/rules/audit`
（0 命中规则）、`GET /api/v1/exposure`（服务暴露面）。逐项映射见
[`docs/security-baseline.md`](security-baseline.md)。

删除 `examples/server-web.json` 里的 `console` 服务后再次 `preflight`，应得到
`semantics.management_lockout`——这是 S1 的负向演示。
