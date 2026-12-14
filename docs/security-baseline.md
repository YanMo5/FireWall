# 服务器防火墙 23 项安全基线：逐项落点与状态

- 状态：与 `internal/compliance`、`GET /api/v1/baseline` 和运维视图“安全基线（23 项）”卡同步
- 判据：只写能指到代码/测试/运行配置的结论；“需外接”表示本仓库不提供该产品，不是“以后再说”

## 1. 状态图例

| 状态 | 含义 |
| --- | --- |
| 已落实 | 本部署已实现且当前开启，判据来自运行状态 |
| 部分 | 主机边界已做，但存在明确缺口（例如进程维度、月度审计、内核参数） |
| 未开启 | 已实现但当前被配置关闭 |
| 需外接 | 不是主机包过滤的职责，需要 IPS/WAF/AV/应用识别/HA/GeoIP/SIEM 等外部能力 |
| 未知 | 本部署无法回答（例如没有已应用策略） |

面板不会把“需外接”显示成“已落实”，也不会把“无法判定”显示成“通过”。API 返回的
`items[]` 每项都带 `evidence` 与 `action`，面板点击可看。

## 1.1 人工二次复验

自动化只能回答“配置与运行状态是什么”，不能替代对外部产品、网络路径和业务行为的现场验证。
运维视图因此把每个模块做成独立页面，并把不确定项送入人工复验队列：

- partial / unknown / external → 必须人工复核，否则显示“待复验”；
- off → 先整改，不允许通过复核；
- 复核记录绑定当前证据哈希；策略/状态变化后自动变为“已过期”，必须重新做；
- 确认 90 天、拒绝 30 天有效；每次提交写入审计链（protection.verify）。

自动状态永远不会因为人工点击而变成“已落实”：外部能力仍显示“需外接”，人工确认只表示
“本次证据已核对/风险已接受”。

## 2. 一、基础访问控制

| # | 检查项 | 状态 | 落点与证据 |
| --- | --- | --- | --- |
| 1 | 默认拒绝 | 已落实（部署了 deny 策略时） | `spec.defaultAction` 必填；两个数据面默认策略均为 deny；`internal/compliance` 检查每个已应用文档 |
| 2 | 端口最小化 | 已落实/未开启 | `spec.services` 逐服务声明端口；策略审计把公网 3306/1433/5432/6379 等标为 `public-database-port` |
| 3 | 源 IP / 地域白名单 | 已落实（IP）/需外接（地域） | 管理端口 `allowFrom` + `spec.management.source`；策略审计标 `public-admin-port`/`management-any-source`；地域阻断需要 GeoIP 数据源 |
| 4 | 协议与状态化 | 部分 | 五元组 + `ct state established,related accept`（nft）与 ALE 状态化（WFP）；进程/用户维度两侧显式拒绝，未实现 |
| 5 | 优先级与定期审计 | 部分 | L2 拒绝同优先级冲突、按 (priority, declaration) 排序；`GET /api/v1/rules/audit` 用主机实时计数器列出 0 命中规则；“每月执行”是流程，不是后台任务 |

## 3. 二、抗攻击与异常流量

| # | 检查项 | 状态 | 落点与证据 |
| --- | --- | --- | --- |
| 6 | 端口扫描 / 探测 | 部分 | 每源新建连接速率（`sourceRatePerSecond`）+ 无效状态丢弃 + 暴破封禁；专用扫描特征库需 IPS |
| 7 | DDoS（SYN/ICMP/UDP/DNS） | 部分 | `synRate`、`icmpRate`、`udpRate`、`sourceMaxConns` 渲染为 nft limit/meter；SYN Cookies、`nf_conntrack_max` 等内核参数不在本仓库接管（S5 未闭环） |
| 8 | CC / 高频请求 | 部分 | `httpRate` 对 80/443 做每源新建连接限制，`sourceMaxConns` 限并发；应用层 CC 需 WAF |
| 9 | 暴力破解 | 已落实（开启时） | 每源阈值 + `cg_ban4` 内核超时集合（ADR-0006 S3）；单连接内多口令需 sshd/auditd 日志联动，未实现 |
| 10 | 畸形包 / 异常协议 | 部分 | `ct state invalid drop` + 空 TCP 标志 / FIN+SYN 丢弃；其余畸形包由内核协议栈处理 |

## 4. 三、应用层与内容级

| # | 检查项 | 状态 | 落点与证据 |
| --- | --- | --- | --- |
| 11 | IPS | 需外接 | 主机包过滤不做深度检测；建议 Suricata/IDS，日志汇聚到 SIEM |
| 12 | WAF | 需外接 | HTTP 语义解析不在本仓库；建议反向代理/WAF |
| 13 | 应用识别 | 需外接 | 需要 L7 指纹库 |
| 14 | 防病毒 / 恶意文件 | 需外接 | 文件还原与病毒库不在包过滤层 |
| 15 | 僵尸网络 / C2 | 部分 | 出向默认拒绝限制外联；已知恶意 IP/域名需要威胁情报/EDR 外接 |

## 5. 四、出站与横向

| # | 检查项 | 状态 | 落点与证据 |
| --- | --- | --- | --- |
| 16 | 出站白名单 | 已落实（出向默认 deny 时） | defaultAction 同时作用于 output 链；策略审计检查出向默认放行 |
| 17 | 高危出站协议 | 已落实/部分 | 策略审计对 25/445/3389/23/21 的出向放行报 `high-risk-egress`；不会偷偷改写策略，只报给运维 |
| 18 | 内网分段 / 东西向 | 部分 | 主机边界可限制本机到同网段；VPC/安全组/交换机 ACL 需网络侧配置 |

## 6. 五、运维、审计与高可用

| # | 检查项 | 状态 | 落点与证据 |
| --- | --- | --- | --- |
| 19 | 管理平面隔离与加固 | 已落实/部分 | 当前部署只监听 `127.0.0.1:8443`，已启用 TLS 1.3 + 本地 CA，HTTP 返回 400；`-client-ca` 可进一步启用 mTLS；管理 VLAN/堡垒机仍由网络侧保证 |
| 20 | 管理员认证 | 部分 | PBKDF2 强口令 + RBAC + 登录制动；SSH 已 key-only（禁止密码/root 登录）；MFA 只有接口与失败关闭，未接 TOTP/WebAuthn |
| 21 | 日志与集中审计 | 部分 | 本地哈希链 + 链头见证 + 审计前置行；`-syslog` 外送 RFC5424/CEF（UDP/TCP/TLS 1.3）；数据面 nft 日志已通过 journald 接入 `/logs`（10k 上限、drop metric、自动重连）；6 个月留存和本地轮转仍由外部策略保证 |
| 22 | 高可用 | 需外接 | 单节点管理面；无 VRRP/会话同步；边界 HA 需要负载均衡/双机方案 |
| 23 | 配置备份与变更 | 部分 | 策略版本不可变 + 审计链；`serverfw backup -data-dir ...` 写出可验证副本（0600）及 `.audit-head` 见证，恢复是停服替换 `store.json` 并复制见证；审批流仍是流程约束 |

## 7. 怎么用

```bash
# 看 23 项状态、证据与整改动作
curl -s -H "Authorization: Bearer $TOKEN" https://console:8443/api/v1/baseline | jq '.summary, .findings'

# 看 0 命中规则（来自每台主机的实时计数器）
curl -s -H "Authorization: Bearer $TOKEN" https://console:8443/api/v1/rules/audit | jq

# 变更前备份
serverfw backup -data-dir /var/lib/crossguard -o /backup/crossguard-$(date +%F).json
# 恢复时同时复制 crossguard-....json.audit-head；旧数据目录先做一次 audit-seal
serverfw audit-seal -data-dir /var/lib/crossguard

# 审计外送
serverfw serve ... -syslog udp://siem.example:514 -syslog-format cef
```

运维视图首页对应两张卡：

- **安全基线（23 项）**：按五类分组，状态徽标 + 点击查看证据/整改动作；`未开启` 会进入告警条，
  高危策略发现也会进入告警条；
- **规则命中审计**：逐主机显示检查规则数、0 命中数；点击查看具体规则，用于第 5 项的月度清理。

## 8. 明确不做的部分

IPS、WAF、应用识别、防病毒、威胁情报、GeoIP 地域库、双机热备与会话同步不在本仓库范围。
它们在基线里是“需外接”，面板不会伪造状态。把它们做成“看起来有”的开关，比没有更危险。

Windows 侧另有一条**用户态 WFP** 过滤后端（A 路线）：它能做入向/出向 allow/block、
默认动作、事务与用户态回滚，但没有每规则计数、洪泛限速和动态暴破封禁。因此第 7/8/9/10
项的“已落实”描述的是 Linux nftables 数据面；面板在有 Windows 主机时会追加说明。
详见 [`docs/windows-dataplane.md`](windows-dataplane.md)。