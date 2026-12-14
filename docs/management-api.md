# CrossGuard 管理面 API：认证、RBAC、审计与安全下发编排

本文对应 `AI_CONTEXT.md` 第 8 节（8.1 认证与权限、8.2 核心 API、8.3 错误码规范），
描述**已经实现**的契约。实现位置：

| 关注点 | 代码 |
| --- | --- |
| 服务装配、TLS 下限、`ServeTLS` | `internal/api/server.go` |
| 路由表（唯一注册点）、中间件链 | `internal/api/routes.go` |
| 认证、CSRF、限流、审计中间件 | `internal/api/middleware*.go` |
| RBAC 矩阵（数据而非 switch） | `internal/api/rbac.go` |
| 策略生命周期与 L1-L4 闸门 | `internal/api/handlers_policy.go`、`handlers_apply.go` |
| 安全下发编排（不碰数据面） | `internal/api/apply.go` |
| 错误信封与状态码映射 | `internal/api/errors.go` |
| 进程入口（本仓库唯一的 socket 绑定） | `cmd/serverfw/serve.go` |

设计红线：本包**没有任何**代码路径能到达 `ApplyPolicy`。它只能拿到
`platform.DataPlane`，而只有 `platform.Engine.Apply` 会铸造 notarised ticket 并武装
回滚；详见 `docs/adr/0003-management-apply-orchestration.md`。

## 1. 启动：`serverfw serve`

```bash
export CROSSGUARD_ADMIN_PASSWORD='...'          # 推荐：避免出现在进程列表/历史里
serverfw serve -addr 127.0.0.1:8443 \
                 -tls-cert server.pem -tls-key server.key \
                 -admin-user admin \
                 -probe-url https://agent-01:9443/healthz
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8443` | 监听地址；管理面只开这一个端口（8.1） |
| `-tls-cert` / `-tls-key` | 空 | 必须成对出现；缺省则必须显式 `-insecure-http` |
| `-insecure-http` | `false` | 明文 HTTP，**仅允许环回地址**，供本地开发 |
| `-admin-user` | 空 | 首次启动创建的管理员用户名（必填，无默认账号） |
| `-admin-password` / `CROSSGUARD_ADMIN_PASSWORD` | 空 | **仅首次启动需要**的引导管理员口令，至少 12 字符；`-data-dir` 中已有该账号时重启可以省略 |
| `-probe-url` | 空 | 每次下发后探测的带外管理地址；为空则**所有下发都会被拒绝** |
| `-probe-timeout` | `10s` | 单次探测超时 |
| `-session-ttl` | `8h` | 会话绝对有效期 |
| `-local-agent` | `false` | 把管理面所在主机登记为 agent（单机部署）；同时开启“管理口自锁”预检。Linux 用 nftables；Windows 用用户态 WFP（需管理员，无每规则计数） |
| `-agent-rpc-loopback` | `false` | 本地 agent 的 DataPlane 调用走 agent 外联 mTLS gRPC（HTTP/2 长轮询 Pull/Push），而不是进程内指针；单节点闭环验证用 |
| `-applied-ruleset` | `<data-dir>/applied.nft`（有 `-local-agent` 时） | ConfirmApply 后持久化的规则集；boot restore unit 读取同路径 |
| `-nft-path` | `/usr/sbin/nft` | 本地 agent 使用的 nft 二进制 |
| `-docker-forward` | `false` | 显式放行 `docker0`/`br-*` 的 IPv4 forward/output，避免 CrossGuard 的 forward drop 盖住 Docker 已发布端口；Docker 自身 filter 仍生效 |
| `-allow-loopback` | `false` | 显式放行 `lo` 双向流量，供本地控制面板/systemd-resolved/环回 probe 使用；这是主机级策略放宽 |
| `-client-ca` | 空 | 客户端 CA bundle；设置后管理监听强制 mTLS |
| `-data-dir` | 空 | 持久化目录；非空时状态写入 `store.json`，同时写 `store.json.audit-head` 见证；旧目录先 `audit-seal` |
| `-syslog` | 空 | 审计行外送地址（`udp://host:514`、`tcp://host:601`、`tls://host:6514`）；空=不外送；TLS 1.3 |
| `-syslog-ca` / `-syslog-cert` / `-syslog-key` | 空 | `tls://` 的私有 CA/客户端证书；cert 与 key 必须成对 |
| `-syslog-format` | `rfc5424` | 外送格式：`rfc5424` 或 `cef` |

使用 `-local-agent` 真正 apply 时，rollback timer 由 `systemd-run` 创建系统级
transient unit；以普通 `User=crossguard` 运行会因 systemd/polkit 交互认证而失败。
单机 agent 部署应使用 root（仍用 `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`
和其余 systemd hardening），或提供等价的受控 systemd 授权。仅管理面/不 apply 时
可用非 root。

启动时的拒绝规则（全部有单元测试覆盖）：首次启动口令缺失或太短、缺少
`-admin-user`、证书与私钥不成对、未显式允许却在非环回地址上跑明文、
探测地址是明文且非环回。

引导口令只用于第一次创建管理员：持久化存储已有该用户名时，重启不再要求口令，
因此 `packaging/serverfw.service` 可以用 `EnvironmentFile=-/etc/crossguard/bootstrap.env`
提供一次性密码，安装完成后删除该文件也不影响后续启动。这样部署机上不会长期
保留一份明文引导凭据。

审计链头 HMAC 使用独立的环境文件 `/etc/crossguard/audit.env`
（`CROSSGUARD_AUDIT_KEY=...`，root:root 0600，放在 `/var/lib/crossguard` 之外）；
unit 已用 `EnvironmentFile=-/etc/crossguard/audit.env` 读取。未设置时只有
seq/hash/entries 一致性校验，没有密钥保护。

进程会明确播报它**做不到**的事，而不是让运维在失败时才发现：

- 存储是内存实现：用户、策略、审计链在重启后消失（单节点/评估用）；
- 本构建没有 Agent 传输层：每个下发都会被拒绝，任何主机都不会被改动；
- 未配置 `-probe-url` 时，探测步骤无法执行，因此下发一律拒绝；
- 明文模式下会话 cookie 是 `Secure`，浏览器不会回传，本地客户端应使用 Bearer 模式。

TLS 下限由 `management.TLSConfig()` 统一给出（TLS 1.3，`h2`/`http/1.1`）；
`internal/archtest` 会扫描源码，任何没有把 `MinVersion` 钉到 `tls.VersionTLS13` 的
`tls.Config` 字面量都会让构建失败。

## 2. 认证与会话（8.1）

| 项目 | 契约 |
| --- | --- |
| 凭据 | 会话 cookie `cg_session`（UI）或 `Authorization: Bearer <token>`（机器客户端） |
| Cookie 属性 | `HttpOnly`、`Secure`、`SameSite=Strict`、`Path=/api/v1` |
| Bearer 申请 | 登录请求带 `X-CrossGuard-Auth-Mode: bearer`，响应体出现 `token` 字段 |
| CSRF | 仅 cookie 模式的双提交：不安全方法必须带 `X-CSRF-Token`，值与登录响应的 `csrfToken` 一致；Bearer 客户端豁免（不是环境凭据） |
| 会话失效 | `POST /api/v1/auth/logout` 立即删除会话；超过 `-session-ttl` 自动失效 |
| 登录失败 | 未知用户与错误口令同样耗时（PBKDF2 空转）、同样文案，且都写审计行 |
| MFA 预留 | 账户 `mfaEnabled=true` 但未配置校验器时**失败关闭**：`403 forbidden`，绝不忽略该标志 |
| 限流 | 登录：按来源 IP，`0.2/s`、突发 `5`；其余 API：按主体（用户 id，退化到 IP），`20/s`、突发 `40`；超限 `429` + `Retry-After` |
| 请求体 | 默认 `1 MiB`，超限即拒绝，不截断 |
| Host 校验 | `Config.AllowedHosts` 非空时启用；`serve` 保持为空（单机环回/显式 TLS 主机名由部署决定） |

## 3. RBAC 矩阵（8.1：管理员 / 审计员 / 只读用户）

矩阵写在 `rbac.go` 的 `Matrix()` 里——是数据，不是 `switch`。路由表只声明“需要哪个
权限”，`authorize()` 未知角色/未知权限一律拒绝（fail-closed）。`internal/api`
的测试会解析下面这张表并与代码比对，两边任何一方漂移都会失败。

<!-- rbac:begin -->
| 权限 | admin | auditor | viewer |
| --- | --- | --- | --- |
| `policy:read` | ✓ | ✓ | ✓ |
| `policy:write` | ✓ | - | - |
| `policy:validate` | ✓ | - | - |
| `policy:apply` | ✓ | - | - |
| `policy:rollback` | ✓ | - | - |
| `agent:read` | ✓ | ✓ | ✓ |
| `log:read` | ✓ | ✓ | ✓ |
| `audit:read` | ✓ | ✓ | - |
<!-- rbac:end -->

授权**先于**资源查找：越权用户请求一个不存在的策略会得到 `403` 而不是 `404`，
因此无法用状态码差异枚举资源是否存在。


## 4. 端点清单（8.2）

路由表 `routes.go:routeTable()` 是**唯一**的注册点，下表与它逐条对应（测试会核对）。
集合端点统一返回 `{"items":[...],"nextCursor":"..."}`，错误统一返回
`{"error":{"code","message","details"}}`。

| 方法 | 路径 | 权限 | 审计动作 | 说明 |
| --- | --- | --- | --- | --- |
| `POST` | `/api/v1/auth/login` | 公开 | `auth.login` | 登录；cookie 或 Bearer 模式 |
| `POST` | `/api/v1/auth/logout` | 仅认证 | `auth.logout` | 销毁会话 |
| `GET` | `/api/v1/auth/session` | 仅认证 | - | 当前主体、角色、权限、CSRF、`authMode` |
| `GET` | `/api/v1/policies` | `policy:read` | - | 策略列表（按 name/status 过滤、游标分页） |
| `POST` | `/api/v1/policies` | `policy:write` | `policy.create` | 创建策略；**保存前**先过 L1-L3 闸门 |
| `GET` | `/api/v1/policies/{id}` | `policy:read` | - | 头行 + 文档 + 版本历史（审计取证用） |
| `PUT` | `/api/v1/policies/{id}` | `policy:write` | `policy.update` | 追加新版本；`expectedVersion` 不符返回 `409` |
| `POST` | `/api/v1/policies/{id}/validate` | `policy:validate` | `policy.validate` | L1-L3（含目标可表达性）并把结果落库 |
| `POST` | `/api/v1/policies/{id}/dry-run` | `policy:validate` | `policy.dry_run` | L4：目标 Agent 上预检；至少一个目标失败即 `422` |
| `POST` | `/api/v1/policies/{id}/apply` | `policy:apply` | `policy.apply` + `policy.apply.phase` | 安全下发（见第 5 节） |
| `POST` | `/api/v1/policies/{id}/rollback` | `policy:rollback` | `policy.rollback` | 恢复历史版本，**只**走 `Applier.Rollback` |
| `GET` | `/api/v1/exposure` | `agent:read` | - | 服务暴露面：每台主机**已确认**版本的服务目录（服务名、协议/端口、允许来源）与机群汇总 |
| `GET` | `/api/v1/protection/modules` | `agent:read` | - | 23 个防护模块的自动状态、证据与人工复验状态 |
| `GET` | `/api/v1/protection/manual` | `agent:read` | - | 待人工复验队列：待复验/过期/拒绝/待整改 |
| `GET` | `/api/v1/protection/modules/{id}` | `agent:read` | - | 单模块详情、人工复核清单与历史 |
| `POST` | `/api/v1/protection/modules/{id}/verify` | `policy:apply` | `{decision,note}` | 人工二次复验；绑定证据哈希，确认 90 天/拒绝 30 天有效 |
| `GET` | `/api/v1/ops/summary` | `agent:read` | - | 运维视图摘要：安全评分、机群、基线汇总、暴露面、防护状态、策略计数与排序后的告警 |
| `GET` | `/api/v1/baseline` | `agent:read` | - | 23 项服务器安全基线：逐项状态（enforced/partial/off/external/unknown）、证据与整改动作 + 策略审计发现 |
| `GET` | `/api/v1/rules/audit` | `agent:read` | - | 0 命中规则审计：用主机实时规则计数器判定未被命中的规则（无采样时返回 note，不臆断） |
| `GET` | `/api/v1/traffic` | `agent:read` | - | 机群流量总览（运维视图数据源）：每台上报主机的速率与规则命中，汇总为 fleet 合计 |
| `GET` | `/api/v1/posture` | `agent:read` | - | 防护态势总览：TLS/RBAC/限流/登录制动/审计链/门禁/回滚武装/漂移/主机健康 |
| `GET` | `/api/v1/users` | `user:manage` | - | 账户列表（不含口令哈希） |
| `POST` | `/api/v1/users` | `user:manage` | `user.create` | 创建账户（口令 ≥12 位，角色 admin/auditor/viewer） |
| `PATCH` | `/api/v1/users/{id}` | `user:manage` | `user.update` | 改角色/禁用；角色变更与禁用会同时吊销该账户全部会话 |
| `DELETE` | `/api/v1/users/{id}` | `user:manage` | `user.delete` | 删除账户；拒绝删除自己与最后一个管理员 |
| `POST` | `/api/v1/users/{id}/revoke-sessions` | `user:manage` | `user.revoke_sessions` | 吊销该账户全部会话，返回吊销数量 |
| `GET`/`PUT` | `/api/v1/hardening` | `user:manage` | `hardening.update` | 主机级防护档：四项抗滥用 + 暴破封禁；关闭项写入审计（`disabled` 清单） |
| `GET` | `/api/v1/agents` | `agent:read` | - | Agent 清单与心跳状态 |
| `GET` | `/api/v1/agents/{id}/stats` | `agent:read` | - | 运行时计数（未接线时 `503 not_configured`） |
| `GET` | `/api/v1/agents/{id}/traffic` | `agent:read` | - | 流量采样：接口字节/包速率 + 规则命中数；未接线时 `503 not_configured` |
| `GET` | `/api/v1/agents/{id}/drift` | `agent:read` | - | 与版本表里 `semanticFingerprint` 比对 |

流量采样的返回体（`GET /agents/{id}/traffic`）：

```json
{
  "at": "2026-11-19T10:00:00Z",
  "interfaces": [{"name":"eth0","rxBytes":5000000,"rxBytesPerSecond":1024.5,
                  "txBytes":2000000,"txBytesPerSecond":512.0,
                  "rxPackets":4000,"rxDropped":0,"txPackets":1500,"txDropped":0}],
  "rules": [{"ruleId":"allow-https","action":"accept","packets":120,"bytes":9800,"packetsPerSecond":2.0}],
  "totals": {"rxBytes":5000000,"txBytes":2000000,"allowedPackets":120,"deniedPackets":30}
}
```

`rules` 只在宿主机的 nft 支持 JSON 导出时存在；`*PerSecond` 是相对上一次采样的差分，
计数器回退时归零。

## 服务暴露面（`/api/v1/exposure`）

服务器防火墙的核心问题不是“规则写了什么”，而是“这台机器向谁暴露了什么服务”。
服务目录（`spec.services`）把这个问题写进策略文档，编译时展开为普通入向 allow 规则；
曝光接口则从**已确认**的版本读出结果：

```json
{
  "at": "2026-11-19T10:00:00Z",
  "agents": [{
    "agentId": "agt_local", "hostname": "web-01", "os": "linux",
    "policy": "pol_...", "policyName": "web-tier", "version": 3,
    "services": [
      {"name": "ssh", "protocol": "tcp", "port": "22", "allowFrom": ["10.10.0.0/16"], "log": true},
      {"name": "https", "protocol": "tcp", "port": "443", "allowFrom": ["any"], "log": false}
    ]
  }],
  "summary": {"agents": 1, "services": 2, "anySource": 1}
}
```

数据源是 `assignment.status=applied` 的那个版本，不是策略头：草稿不会出现在暴露面里。
读取失败的主机是一行带 `error` 的记录，绝不会被渲染成“没有暴露”。

防护档的其它字段：

| 字段 | 默认 | 防护 |
| --- | --- | --- |
| `invalidDrop` | true | 无连接/无状态的包 |
| `synRatePerSecond` / `synBurst` | 200 / 400 | SYN Flood |
| `sourceRatePerSecond` / `sourceBurst` | 50 / 100 | 每源新建连接（扫描/探测抑制） |
| `sourceMaxConns` | 200 | 每源并发连接（连接耗尽） |
| `icmpRatePerSecond` / `icmpBurst` | 100 / 200 | ICMP Flood |
| `udpRatePerSecond` / `udpBurst` | 200 / 400 | UDP/DNS Flood |
| `httpRatePerSecond` / `httpBurst` | 30 / 60 | 80/443 每源新建连接（CC 的服务器侧一半） |
| `malformedDrop` | true | 空 TCP 标志、FIN+SYN |

防护档里的暴破封禁（`bruteForce`）结构：

```json
{"enabled": true, "ports": [22], "attemptsPerMinute": 6, "banSeconds": 3600, "maxEntries": 65536}
```

`PUT /api/v1/hardening` 省略 `bruteForce` 时保留当前子档（旧客户端不会因为"没写这个字段"
而关掉保护）；显式关闭请提交完整对象并把 `enabled` 置为 `false`。

Linux 数据面把它渲染成 nftables 的 `flags dynamic,timeout` 集合与每源 meter：
超过预算的源地址被写入 `cg_ban4`，由内核在 `banSeconds` 后自动解除。WFP 数据面**不实现**
该能力（见第 8 节），因此在 Windows 主机上它不会生效，也不会假装生效。

## 运维摘要（`/api/v1/ops/summary`）

运维视图首屏只轮询这一个聚合接口（每 5 秒）。服务端负责计算：

| 字段 | 内容 |
| --- | --- |
| `security` | 安全评分、等级、是否已配置、23 项基线汇总、策略发现数、服务/任意来源数 |
| `fleet` | 主机总数、在线数、已应用数、Linux/Windows 分布 |
| `hardening` | 开启项/总数、关闭项、暴破封禁状态，以及只读的防护档（viewer 也能看） |
| `audit` | 审计链校验结果与条数 |
| `policies` | 草稿/已验证/L4 通过/已应用/已中止/已回滚计数 |
| `alerts` | 服务端排序并截断的告警（critical → warn） |

评分公式是服务端契约：评估分母只取 `enforced+partial+off`（`external` 与
`unknown` 不计入），每个高危策略发现扣 5 分；没有已应用策略时显示“未配置”，
不是 100。详细页（暴露面/基线/规则审计）仍按需拉各自的接口，避免每 5 秒重读全部策略文档。

## 防护模块与人工复验（`/api/v1/protection/...`）

23 项基线中的每一项都是一个**独立页面**（`protection/modules/{id}`），页面包含自动状态、证据、
整改动作、逐项人工复核清单和历史记录。自动状态与人工复核严格分离：

| 自动状态 | 人工要求 | 复核状态 |
| --- | --- | --- |
| `enforced` | 不强制 | `auto`（如提交过则显示记录） |
| `partial` / `unknown` / `external` | 必须人工二次复验 | `pending` |
| `off` | 必须先整改，不能“确认通过” | `action_required` |

复核提交 `POST /api/v1/protection/modules/{id}/verify`，请求体：

```json
{"decision": "confirmed|rejected", "note": "证据、测试方法、结论（至少 12 字符）"}
```

- 复核绑定当前 `evidenceHash`：策略/状态/证据变化后自动变为 `stale`，必须重新复核；
- 确认有效期 90 天，拒绝 30 天；过期同样回到队列；
- `off` 的模块不能被确认通过，必须先开启并重新渲染；
- 每次复核写入审计链（`protection.verify`），记录操作者、决定、证据哈希与有效期；
- viewer 只读，提交需要 `policy:apply`（当前仅 admin）；
- 队列接口 `GET /api/v1/protection/manual` 只返回待复验/过期/拒绝/待整改项。

## 安全基线（`/api/v1/baseline`）与规则审计（`/api/v1/rules/audit`）

`baseline` 把 23 项服务器检查单变成可评估的 JSON：`items[]` 每项含
`id/name/status/evidence/action`，`status` 是 `enforced|partial|off|external|unknown`；
`findings[]` 是策略审计结果（公网数据库端口、公网管理端口、管理口无来源限制、
高危出向协议、port=any 放行、default allow）。逐项映射见
[`docs/security-baseline.md`](security-baseline.md)。

`rules/audit` 用每台主机的实时规则计数器判定 0 命中规则：`agents[].unused[]` 列出
`ruleId/action/protocol/port/source/destination`。没有采样器或主机未上报规则计数时返回
`note`（“无法判定”），不会把不可观测当作“全部未命中”。

配置备份是 CLI，而不是下载接口（下载会把口令哈希与整条审计链交给错误的缓存）：

```bash
serverfw backup -data-dir /var/lib/crossguard -o /backup/cg-20261119.json
```

备份写出前会 `LoadSnapshot`、校验审计链和 `.audit-head` 见证，文件权限 0600；恢复是停服替换
`store.json`、同时复制备份旁的 `.audit-head` 后再启动。备份报告里的 `sha256`
可用于离线核对副本。旧目录没有见证时先执行一次 `serverfw audit-seal -data-dir`。

加载和备份共用同一套完整性判定：哈希链必须逐行匹配，且 `len(audit)` 必须等于
单调递增的 `seq`。后者专门抓“删除尾部若干行、保留前面完整链”的截断——纯 prev-hash
行走看不出这种篡改。任何一项不成立，`LoadSnapshot` 拒绝加载、`serverfw backup`
以非零退出且不写出文件，避免把截断的审计链当成可恢复备份。

## 运维视图（`/ui`）

管理面自带一个无需构建步骤的静态运维视图：

- `GET /ui`：HTML 外壳（公开静态资源，不含任何数据或凭据）；
- `GET /ui/app.css`、`GET /ui/app.js`：样式与脚本；
- 页面加载后先请求 `GET /api/v1/auth/session`：已登录则直接进入，否则显示登录表单；
- 左侧导航分为 **安全总览 / 服务暴露面 / 安全基线 / 规则审计 / 审计日志 / 防护策略 / 人工复验**，
  以及由 `/api/v1/protection/modules` 动态生成的 **23 个防护模块页面**（访问控制、攻击防护、
  应用层与威胁、出向与内网、运维管理五组）；
- 每个模块页面展示自动状态、证据、整改动作、逐项人工复核清单、复验历史；不确定项
  （partial/unknown/external）进入人工复验队列，off 进入待整改；
- 首屏每 2 秒轮询 `/api/v1/traffic`，每 5 秒轮询 `/api/v1/ops/summary` 与
  `/api/v1/posture`，每 30 秒轮询模块目录；暴露面、基线、规则审计只在对应页面打开时加载，
  并在停留期间每 30 秒刷新一次。标签页隐藏时暂停轮询，恢复可见后立即补一次；
  连续失败按 2s→30s 退避，不把管理面打成一堵重试墙；
- 总览：评分环与基线分解、四层防线（基线/暴露面/主机防护/审计链）、告警分级筛选、
  防护态势、吞吐曲线（1/3 分钟窗、悬停读数）、动态观测、可搜索主机表；
- 页面使用 hash 路由（`#/dashboard`、`#/baseline`、`#/module/19`），可深链、可前进后退；
  窄屏下侧栏变为抽屉，菜单键与 Escape 均可关闭；
- 防护策略页把九项开关按“连接状态 / 速率与并发 / 洪泛防护 / 暴力破解”分组；
  管理员可逐项调整阈值（服务端校验 0..上限、速率/突发成对约束），关闭任一项前
  弹出确认抽屉，确认后才写入审计；
- viewer 角色可通过摘要读取只读防护档与模块状态；复验提交和阈值/开关修改仅管理员
  （`policy:apply`），按钮禁用并提示原因。

安全约束：

- 大屏自身带 CSP `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self';
  object-src 'none'; manifest-src 'none'; worker-src 'none'; base-uri 'none';
  frame-ancestors 'none'; form-action 'self'`（覆盖 API 的 JSON 专用策略），
  无内联脚本、无内联事件属性、无外部 CDN、不可被 iframe 嵌入；
- 全局响应头另有 `Permissions-Policy`（相机/麦克风/定位等全部拒绝）、
  `Cross-Origin-Opener-Policy: same-origin`、`Cross-Origin-Resource-Policy: same-origin`、
  `X-Permitted-Cross-Domain-Policies: none`、`X-Robots-Tag: noindex, nofollow`；
- 所有来自服务端的字符串都以 `textContent` 写入，不使用 `innerHTML`；
- 复验、退出、防护档修改都带 `X-CSRF-Token`（Cookie 模式双提交），不只依赖会话 Cookie；
- HTTPS 下数据走浏览器会话 Cookie（HttpOnly + SameSite=Strict）；明文环回开发模式下
  Cookie 无法回传，UI 自动改用 Bearer，token 只存 `sessionStorage`，不写入 URL 或 HTML。

单机部署可以直接让大屏显示本机流量：

```bash
serverfw serve -addr 127.0.0.1:8443 \
  -tls-cert /etc/crossguard/tls/server.crt \
  -tls-key /etc/crossguard/tls/server.key \
  -admin-user admin -admin-password '至少十二个字符' -local-agent \
  -probe-url https://127.0.0.1:8443/healthz
# 浏览器打开 https://127.0.0.1:8443/ui
# 自签 CA 需导入浏览器信任；CLI 用 curl --cacert ca.crt
```

`-local-agent` 把管理面所在主机登记为 agent（ID `agt_local`），每 15 秒心跳一次，
并通过 `Traffic` 采样器把本机 `/proc/net/dev` 与 `nft` 规则计数送进大屏；
非 Linux 主机上接口读数不可用，页面会显示采样错误而不是零值。

## 探针：`/healthz` 与 `/readyz`

- `GET /healthz`：只证明进程在服务，永远 200；
- `GET /readyz`：存储可读 + 审计链校验通过才 200，否则 503 并给出原因（`unready: audit chain: ...`）。
两者**不需要凭据**：需要凭据的探针无法报告"凭据存储本身挂了"。

## 防护态势（`/api/v1/posture`）

大屏顶部那条「防护态势」来自这个接口：它把产品内建的检测与措施聚合成一个可渲染的状态板，
每个条目只有四种状态：`ok`（成立）、`warn`（不成立/异常）、`idle`（健康但当前无对象，例如没有进行中的下发）、
`unknown`（本部署无法回答，例如数据面没有实现该探针）。

| id | 名称 | 判定依据 |
| --- | --- | --- |
| `tls` | 传输加密 | 监听是否启用 TLS（明文只允许回环） |
| `rbac` | RBAC | 静态：3 角色 / 8 权限，未知默认拒绝 |
| `rate-limit` | 限流 | 实际生效的三档速率 |
| `login-lockout` | 登录制动 | 近 1 小时失败登录次数 + 锁定策略 |
| `audit-chain` | 审计防篡改 | `VerifyAudit`：链完整性与尾部截断检测 |
| `deny-audit` | 拒绝合规 | 近 1 小时被拒绝的请求数（超预算只记日志） |
| `gates` | 策略门禁 | 策略生命周期计数（已应用/已回滚/草稿/中止） |
| `rollback` | 回滚武装 | 逐台 `ValidateRollbackArmability`：武装/空闲/异常 |
| `drift` | 规则漂移 | 逐台比对 `rulesetFingerprint` 与版本表 |

每台主机还单独给出 `health` / `rollback` / `drift` / `policy` 四项探针结果，
以及 `audit`（链状态）、`policies`（生命周期计数）、`access`（近 1 小时拒绝与登录统计）。
| `GET` | `/api/v1/metrics` | `agent:read` | - | Prometheus 文本格式（`version=0.0.4`）：姿态、审计链、策略、逐主机探针 |
| `GET` | `/api/v1/logs` | `log:read` | - | 数据面判决日志（AI_CONTEXT.md 9.2 字段） |
| `GET` | `/api/v1/audit` | `audit:read` | `audit.read` | 审计查询：actor/role/action/outcome/resource/method/path/requestId/sourceIp/status/from/to/order/cursor/limit；`order=desc` 用 seq 游标稳定分页；**读取审计本身也被审计** |
| `GET` | `/api/v1/audit/export` | `audit:read` | `audit.read` | 按同一过滤条件导出 NDJSON（最多 10000 行） |
| `GET` | `/api/v1/audit/verify` | `audit:read` | `audit.read` | 校验哈希链（第 6 节） |

相对 8.2 的表格，实现额外提供 `logout`、`session`、`audit/verify` 与策略详情
`GET /policies/{id}`：前三个是会话与取证的最小闭环，最后一个是不让运维为了看一眼
文档而拉整页列表。

## 5. 安全下发编排（对应 AI_CONTEXT.md 10.2）

策略状态机：

```
draft ──validate──▶ validated ──dry-run──▶ dry_run_ok ──apply──▶ applying ──▶ applied
                                                      │              │
                                                      │              ├──▶ aborted（被拒绝：回滚已武装/已恢复）
                                                      │              └──▶ partially_applied（部分生效且无法回滚）
terminal: applied / rolled_back / aborted（要再下发必须先出新版本）
```

`POST /policies/{id}/apply` 的拒绝顺序（每一步都发生在改动任何主机**之前**）：

1. `expectedVersion` 不符 → `423 management.stale_version`；
2. 文档完整性（checksum / fingerprint 与落库不一致）→ `409`；
3. 状态是 `applying` → `409 management.apply_in_flight`；已是 `applied` → `409`；
4. 状态为 `draft`/`validated`，**或**没有针对当前 checksum 的成功 L4 记录 →
   `423 management.dry_run_required`（“跑过一次 dry-run”不够，必须是**这一版**）；
5. 目标 Agent 离线/心跳过期 → `423 management.agent_offline`；
6. 以 `-local-agent` 运行时，策略没有任何入向 allow 覆盖管理监听端口，或某条无条件 deny
   会吞掉它 → `423 management.lockout_risk`（S1 防自锁：在提交前就拒绝“切断面板自身”的变更）；
7. 审计预写行失败 → `500 audit_unavailable`，状态回退，主机不变。

通过后逐 Agent 走 `platform.Engine.Apply`（准备 → 武装回滚 → 应用 → 带外探测 →
确认/回滚）。响应：

- 全部确认：`200` + `ApplyReport`（`state=applied`）；
- 任一 Agent 在动到内核前拒绝：`423 safety_precondition_unmet`，`details` 就是
  `ApplyReport`，其中 `rollbackArmed` 列出仍处于武装状态的 Agent；
- 舰队中后段拒绝且自动回滚开启（默认）：先前的 Agent 被本 API 恢复，
  `autoRolledBack` 列出它们；
- 自动回滚被关闭或恢复失败：`423` + `state=partially_applied`——这是安全失败，
  不是 500，运维必须拿到逐 Agent 报告。

`ApplyReport` 关键字段：`policyId`、`version`、`state`、`agents[]`
（`agentId`、`state`、`phase`、`ticketId`、`semanticFingerprint`、`phases`、
`refusalCode`、`durationMs`）、`rollbackArmed[]`、`autoRolledBack[]`。

回滚请求需指定历史版本：

```json
{"version": 2, "agentIds": ["linux-01"], "reason": "verify ssh rollback"}
```

响应 `200` 携带 `policy`（新状态 `rolled_back`）、`version` 与逐 Agent
`results[]`（`agentId`、`platform`、`ok`、`error`）。版本不存在 → `404`，因此
“回滚到 0 顺便解除武装”这种请求不可达。

每次下发写两条主审计行（`policy.apply` 的 `started` 与 `succeeded`/`aborted`），
外加逐 Agent/逐阶段的 `policy.apply.phase` 行——所以一个在探测阶段挂住的下发在审计
里依然可见，而不是“从未发生”。

## 6. 审计链（防篡改）

- `Store.AppendAudit` 独占链规则：由存储分配 `seq`、`prevHash`、`hash`，调用方只提供
  载荷。因此并发写入也不会破坏链，链规则只有一处实现；
- `Store` 接口**没有**更新或删除审计的方法（append-only 是类型层面的约定）；
- `GET /api/v1/audit/verify` 永远返回 `200`：`{"ok":false,"entries":N,
  "firstBrokenSeq":K,"detail":"..."}` 表示“校验跑过了，并发现第 K 条断了”。断链同时
  以 `error` 级别写入服务日志；把验证结果做成 4xx/5xx 只会让监控误判为“接口挂了”；
- 每行审计都必须能回答：谁、做了什么、对哪个资源、从哪个 IP、哪个 `requestId`、
  结果如何（`actorId/actorUsername/actorRole/action/resourceType/resourceId/
  sourceIp/userAgent/requestId/outcome/statusCode`）。成功登录行必须带真实
  `actorId/actorRole/statusCode`，不能记成 anonymous。
- **链头见证**：每次快照同时写 `store.json.audit-head`（`seq/hash/entries/updatedAt`，
  可选 HMAC）。启动、备份、审计校验都要求见证与链一致；缺见证拒绝加载，旧数据目录
  用 `serverfw audit-seal -data-dir <dir>` 一次性迁移；首次启用或轮换
  `CROSSGUARD_AUDIT_KEY` 时用 `audit-seal -rekey`（仍要求 seq/hash/entries 与 store 一致，
  不会接受不匹配的旧头）。快照先写
  `.audit-head.next`，store 落盘后再提升为正式见证；若进程在两次 rename 之间崩溃，
  下一次加载只在 next 与 store 一致且 seq 更大时才会恢复它。
- **HMAC**：设置 `CROSSGUARD_AUDIT_KEY` 后见证带 HMAC；密钥应在数据目录之外
  （systemd credential/KMS 注入）。未设置时只有一致性校验，没有密钥保护。
- 备份副本旁边必须一起复制 `.audit-head`；只恢复 `store.json` 会因缺见证被拒绝。
- **boot restore**：`ConfirmApply` 在 disarm 后把已确认 candidate 提升为
  `<data-dir>/applied.nft`，同时写 `.sha256`。`packaging/crossguard-restore.service`
  在 `network-pre.target` 前校验 checksum、`nft --check` 后加载；缺文件/校验失败/
  语法失败会加载 fail-closed 应急表（SSH+loopback，forward drop），不会让主机无过滤
  启动。它只恢复已确认规则集，不是第二条策略 apply API。

## 7. 错误码（8.3）

```json
{"error":{"code":"management.dry_run_required","message":"policy pol_... v1 has not passed an L4 dry-run; run dry-run first"}}
```

| 状态 | `code`（典型值） | 含义 |
| --- | --- | --- |
| `400` | `invalid_argument` | 参数/JSON 错误（含未知字段、超大请求体） |
| `401` | `unauthenticated` | 无凭据、会话失效、口令错误（文案不区分用户是否存在） |
| `403` | `forbidden` / `csrf_failed` | 权限不足；cookie 模式缺 CSRF 令牌；账户要求 MFA 但未配置校验器 |
| `404` | `not_found` | 资源不存在（**在授权之后**才判断） |
| `409` | `policy_conflict` / `management.apply_in_flight` / `management.stale_version` | 名称或版本冲突、并发下发 |
| `422` | `validation_failed` | L1-L3 或 L4 校验未通过（`details` 带闸门报告） |
| `423` | `safety_precondition_unmet` / `management.lockout_risk` | 安全下发条件未满足：回滚未武装、管理通道不可达、dry-run 缺失；或策略会切断管理监听端口 |
| `429` | `rate_limited` | 触发限流；带 `Retry-After` |
| `500` | `internal` / `audit_unavailable` | 内部错误；审计不可写（此时请求被拒绝，主机未变） |
| `503` | `not_configured` / `agent_unreachable` | 能力未接线（如 L4 runner、统计）或 Agent 不可达 |

## 8. 已知边界（真实但不完整的地方）

| 限制 | 现状 | 影响 |
| --- | --- | --- |
| 持久化 | 内存 Store + `-data-dir` 单机文件快照（PostgreSQL 仅端口契约） | 未开 `-data-dir` 时重启丢策略与审计链；无多节点共享 |
| Agent 传输 | 本构建未接线（`noAgentTransport`） | 下发逐 Agent 失败，任何主机都不会改变 |
| L4 dry-run | 未配置 runner | `dry-run` 返回 `503`，因此 `apply` 必然被 423 拦住（安全方向正确） |
| 统计/漂移 | 依赖 Agent 上报 | 未接线时 `503`；不猜测 |
| MFA | 只有接口与失败关闭 | 真实校验器接入前，`mfaEnabled` 账户无法登录 |
| WFP 暴破封禁 | 未实现（Linux 侧已实现） | Windows 主机不渲染 `cg_ban4`；差异记录在 `docs/server-firewall.md` |
| syslog/CEF 外送 | 已接线（UDP/TCP/TLS 1.3，rfc5424/cef）；支持私有 CA 与 mTLS | 逐条同步 dial，无队列/重试；本地留存/轮转仍需 SIEM 或日志系统负责，审计链不能删行 |
| 数据面日志 | `LogEvent`/`AppendLogs` 已定义，但本构建没有生产消费者；`GET /logs` 在真实部署中通常为空 | 管理面审计完整，数据面放行/拒绝判定尚未进入审计链 |
| 内核参数基线 | 未接管（S5 未闭环） | SYN Cookies、conntrack 上限需发行版/配置管理落地 |
| 多节点 | 单进程 | 会话与限流是进程内的；多节点需共享 Store/SessionStore |