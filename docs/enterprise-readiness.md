# CrossGuard 企业级就绪度评估与实施路线

> 结论先行：当前代码是**可运行的受控 MVP**（策略门禁、安全下发、审计链、可观测性骨架都是真的），
> 但距离"企业级落地"还差 **6 个能力域**。本文件把差距、任务、验收证据和顺序固定下来，
> 避免"全面优化"变成无边界重构。

## 0. 评级口径

| 等级 | 含义 |
|---|---|
| L0 | 未实现，仅有文档 |
| L1 | 可演示（单机、内存、无运维面） |
| L2 | 可受控试点（有硬性门禁与证据，单点故障可接受） |
| L3 | 可生产（持久化、HA、可运维、可审计、可回滚） |
| L4 | 可对外交付（合规证据、供应链签名、支持矩阵） |

现状：**L2（受控 MVP）**。目标：**L3**，个别域需先补到 L2 才能谈 L3。

## 1. 现状与差距

### 1.1 身份与授权（现状 L2）

| 能力 | 现状 | 差距 |
|---|---|---|
| 口令 KDF | PBKDF2-HMAC-SHA256 210k（`auth.go`） | 企业基线是 Argon2id；需可配置并支持在线迁移 |
| 账户管理 | 用户 CRUD / 禁用 / 改角色 / 吊销会话已实现，含最后管理员保护 | 无审批流、无 SCIM/LDAP |
| MFA | `MFAVerifier` 接口存在，无实现 | TOTP/WebAuthn 需落地 |
| 会话 | 进程内 `MemorySessions`，8h TTL | 无多节点共享、无按用户吊销、无并发会话上限 |
| 授权 | 3 角色 / 8 权限矩阵，默认拒绝 | 无资源级（策略/主机）细粒度授权、无审批流（双人复核） |

### 1.2 传输与接口（现状 L2）

- TLS 1.3 下限由 `management.TLSConfig` 单点强制；当前服务器已启用 TLS 1.3 + 本地 CA，HTTP 8443 返回 400；
- `-client-ca` 可启用控制台 mTLS；agent 外联使用独立 mTLS gRPC；
- 缺口：证书只能启动时传文件（无热加载）、控制台未启用 mTLS、无请求体 schema 版本协商、无 API 版本弃用策略。

### 1.3 持久化与高可用（现状 L0）

- 单节点 `FileStore` 已启用（原子快照 + `.audit-head` 见证），重启不丢用户/策略/审计；
- 缺口：PostgreSQL 实现（`Store` 端口已定义）、多节点会话共享、
  审计链每日根哈希外送 WORM/SIEM、跨主机 HA。

### 1.4 数据面能力（现状 L1）

| 能力 | 现状 | 企业差距 |
|---|---|---|
| 五元组 + 默认拒绝 + 状态检测 | Linux 渲染已实现并用真实内核验证（L4 PASS） | — |
| 进程/用户维度 | 两侧均拒绝（fail-closed） | 需 eBPF/cgroup 与 WFP ALE_APP_ID |
| IPv6 | 显式 drop（未建模） | 需 v6 语义与双栈策略 |
| 速率/连接限制 | 已实现四条基线（invalid / SYN / 按源新建 / 按源并发）+ 暴破封禁（ADR-0006 S3） | WFP 侧仍需 token bucket；内核参数基线未实现 |
| 域名/应用识别 | 无 | 需 DNS 代理或 SNI 分类 |
| 入站 | Linux 可（规则生效）；WFP 显式全阻断 | WFP 需包层 + 重注入 |
| 转发/NAT | Docker 模式显式放行 docker0/br-* IPv4 forward；其他 forward 仍 drop | 路由/NAT 场景需显式建模 |

### 1.5 观测与告警（现状 L2）

- 已有：`/api/v1/traffic`、`/api/v1/posture`、`/api/v1/baseline`、`/api/v1/rules/audit`、
  Prometheus `/metrics`、结构化日志、审计哈希链、`-syslog` 的 RFC5424/CEF 外送；
- 缺口：无本地日志轮转（审计链不可删行，留存交给 SIEM）、无告警规则与静默、
  无追踪（request_id 已贯通，但无 span）。

### 1.6 供应链与交付（现状 L2，证据未闭环）

- 2026-12-09 已补：`serverfw version/--version`、`release-check`、build/SBOM/sign/
  verify/rollback 脚本、tag 触发的 release workflow、CI 依赖/漏洞扫描；
- 仍缺：真实 tag 的 SBOM/cosign/provenance evidence、MSI/驱动 WHCP+EV 签名、
  正式 deb/rpm/MSI 安装包、升级/回滚演练。零第三方依赖仍是优势，但它不是供应链证明；
- G4 的准确状态是**工程就绪、证据阻断、禁止发布**（见 `docs/release-gates.md` §10）。

### 1.7 运维与支持（现状 L1）

- 无配置文件（只有命令行 flag）、无 `/healthz`、无诊断包、无版本端点、无灰度下发、无容量规划文档。

## 2. 实施路线（按依赖排序）

### P0 —— 没有这些不能叫"落地"

| # | 任务 | 落点 | 验收证据 |
|---|---|---|---|
| P0-1 | PostgreSQL Store（含事务化策略+版本+状态、审计链追加） | `internal/api/store.go` 新实现 | storeContract 全绿；断电重启后审计链 `ok` 且条数不回退 |
| P0-2 | 用户与角色管理 API（CRUD + 禁用 + 角色变更即时生效） | `handlers_users.go` + RBAC | 新增 `TestRoleChangeTakesEffectImmediately`；审计行含 actor |
| P0-3 | 会话外置 + 按用户吊销 | `SessionStore` 实现 | 多实例登录同一会话可读；吊销后旧 token 立即 401 |
| P0-4 | 审计链每日根哈希外送（SIEM/WORM）与验签 | `audit.go` + exporter | 篡改中间/尾部行均被 `/audit/verify` 与外部锚点双重发现 |
| P0-5 | 安装与升级（deb/rpm/MSI + systemd unit + 最小权限） | 新 `packaging/` | 干净主机一条命令安装、升级、回滚；服务以非 root + capabilities 运行 |
| P0-6 | `/metrics`（Prometheus）与 `/healthz` | `management` | 抓取到 posture/traffic/gate 指标；K8s 探针可用 |

### P1 —— 生产稳定性

| # | 任务 | 说明 |
|---|---|---|
| P1-1 | Agent 传输层（mTLS + 双向认证 + 心跳 + 指令队列） | 单节点 agent 外联 mTLS/Pull-Push 已打通；远程独立 agent 与签名 ticket 未完成 |
| P1-2 | WFP 驱动补 Snapshot/Watchdog/InstallFilters IOCTL + HLK | 让 Windows 侧从"骨架"变成"可测" |
| P1-3 | 策略灰度（按标签分批 + 失败自动停止） | 复用 `targetAgents` 与 auto-rollback |
| P1-4 | 限速/连接数保护（nft set + meter） | 抗 SYN 洪泛与连接表耗尽 |
| P1-5 | 日志留存（SQLite/PG 分区 + 轮转 + 导出） | nft 日志已接 journald → FileStore（10k 上限、2s 合并、drop 指标）；无长期轮转/归档 |

### P2 —— 企业级体验

- 双人复核（apply 需第二人批准）、变更窗口、策略 diff 视图；
- 大屏企业化：多集群切换、SLA 面板、告警列表、拓扑图、导出 PDF 报告；
- SBOM/签名/SLSA 纳入 CI 门禁（G4 证据）；
- 容量与性能基线（PPS/时延/并发连接，含 `eBPF` 演进路径）。

## 3. 本轮可立即交付的切片（建议顺序）

1. **P0-6 观测面**：`/metrics` + `/healthz` + 大屏告警面板（1-2 天，风险最低）；
2. **P0-2 身份面**：用户管理 API + 角色即时生效（2 天，安全收益最高）；
3. **P0-1 持久化**：PostgreSQL Store + 事务（3-5 天，是 HA 与审计锚定的前置）；
4. **P0-5 交付面**：打包/服务单元/最小权限（2-3 天，决定能否真的装上机器）。

## 4. 明确不做（本轮不承诺）

- 高性能网关 / NGFW 全量功能 / IPS 规则库 / DDoS 清洗 / 多租户计费（与 AI_CONTEXT §1.3 非目标一致）；
- WFP 完整 HLK 认证（需要自建 controller 与多轮 resubmit，非代码工作）。

## 5. 进展快照（2026-11-19）

| 项 | 状态 | 证据 |
| --- | --- | --- |
| P0-6 观测面 | ✅ 完成 | `GET /api/v1/metrics`（Prometheus 0.0.4）、`/healthz`、`/readyz`、大屏告警条；提交 `d90128c` |
| P0-2 身份面 | ✅ 完成 | 用户 CRUD/禁用/改角色/吊销会话、最后管理员保护、身份审计；提交 `8445b41` |
| P0-1a 文件型持久化 | ✅ 完成 | 原子快照 + 写后落盘 + `-data-dir` + 重启幂等；强杀演练：`/readyz` 链 4 条通过、崩溃前账号重启后可登录；提交 `09d8699` `ecb4a1b` `6c2c8f5` `4fa5502` |
| P0-1b PostgreSQL | ⏸ 待环境 | schema 与事务边界已冻结（`docs/postgres-schema.sql`，`5e52cf7`）；本机无驱动/无实例/离线，无法编译与验证 |

> 结论：A、B 与 C 的可验证部分（单机持久化 + 断电恢复）已交付；PG 后端是环境阻塞项，不是设计或代码缺口。

### 5.1 追加进展（同日）

| 项 | 状态 | 证据 |
| --- | --- | --- |
| 管理面 mTLS | ✅ | `-client-ca`；无客户端证书时握手失败，持证请求 200（`TestMutualTLSRequiresAClientCertificate`） |
| 编译期锁死证明 | ✅ | 每个 `ApplyPolicy` 首句必须是票据门禁（AST 证明） |
| 运行期最小权限 | ✅ | `packaging/serverfw.service` + `TestSystemdUnitIsLockedDown` |
| 数据面抗滥用 | 🟡 四条基线（invalid 丢弃 / SYN 200每s / 按源新建 50每s / 按源并发 200），Kali `nft -c` 全部通过 | `b455be7` `f3a7707` `f147e2a` |
| 基线 vs 指纹 | ✅ 决策：不进入共享指纹（ADR-0005），archtest 强制 | `9d38581` |
| WFP 侧等价限速 | ⏳ P1 | 需驱动内 token bucket；未实现，已记为已知差异 |
| PostgreSQL 后端 | ⏸ 环境阻塞 | 需驱动或实例（见 ADR-0004） |

### 5.2 服务器防火墙转换（ADR-0006）

| 项 | 状态 | 证据 |
| --- | --- | --- |
| S2 服务目录 | ✅ | `spec.services` 展开为普通 allow 规则（参与 L2/L3/指纹）；`TestCatalogExpandsIntoInboundAllowRules`；示例 `examples/server-web.json` |
| S1 防自锁（静态） | ✅ | `spec.management` + `semantics.management_lockout`；`TestDeclaredManagementChannelMustStayReachable` |
| S1 防自锁（运行时） | ✅ | `-local-agent` 下按监听端口预检，`423 management.lockout_risk`；`TestApplyRefusesListenerLockout` |
| 暴露面接口/视图 | ✅ | `GET /api/v1/exposure` 与运维视图“服务暴露面”卡；`TestExposureReportsConfirmedServiceCatalog` |
| 防护档真实生效 | ✅（修复） | 此前 hardening 只存不渲染；现经 provider 进入候选与 L4；`TestPrepareRendersTheHardeningProfileInForce` |
| S3 暴破封禁 | 🟡 Linux 已实现，待目标机 `nft -c` 证据 | 渲染测试通过；本机 Windows 无 nft，L4 证据未补 |
| S4 转发/NAT | 🟡 Docker 模式 | `-docker-forward` 显式放行 docker0/br-* IPv4 forward；其他 forward 仍 drop；路由/NAT 未建模 |
| S5 内核参数基线 | ⏳ 未闭环 | 未读/未写 sysctl |
| S6 syslog/CEF 外送 | ✅ 外送，🟡 本地轮转 | `internal/audit/syslog`（RFC5424/CEF，UDP/TCP/TLS 1.3）、`-syslog`；本地留存交给 SIEM；无队列/重试 |
| 23 项安全基线 | ✅ | `GET /api/v1/baseline` + 面板；IPS/WAF/AV/应用识别/HA 明确标 `external`；`docs/security-baseline.md` |
| 0 命中规则审计 | ✅ | `GET /api/v1/rules/audit` 用主机实时计数器；无采样时返回“无法判定” |
| 配置备份 | ✅ | `serverfw backup -data-dir ...`：加载并校验审计链/链头见证后写出 0600 副本及 `.audit-head`，报告 SHA-256 |
| Windows 基础过滤（A） | 🟡 代码/单测完成，未在提权环境验收 | 用户态 WFP（`fwpuclnt.dll`）入向/出向 allow/block + 事务 + 用户态回滚；无每规则计数/洪泛/暴破；见 `docs/windows-dataplane.md` |
| Windows 内核驱动（B） | ⏳ Phase 1 | 过滤器快照/事务/看门狗 IOCTL 尚未定义；需 WDK 构建与签名 |

### 5.3 单机生产部署快照（2026-12-14）

- policy v5 applied，agent appliedVersion=5；
- 管理面 TLS 1.3，HTTP 8443 返回 400，probe 使用 HTTPS；
- SSH key-only：PasswordAuthentication no、PermitRootLogin no、MaxAuthTries 3；
- 8080/5432 host publish 已删除，80/API 正常；
- score 13/D，audit 106 条，nft 日志 action/version 正常；
- journald /logs 消费者已接通，logs_dropped_total=0；
- 内核 6.12.121 已安装，真实 reboot 由服务器本地 timer 在 2026-12-15 02:00 执行。
