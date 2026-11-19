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
| 账户管理 | 仅 `serve` 启动时 bootstrap 一个 admin | 无用户 CRUD / 角色变更 / 禁用 API |
| MFA | `MFAVerifier` 接口存在，无实现 | TOTP/WebAuthn 需落地 |
| 会话 | 进程内 `MemorySessions`，8h TTL | 无多节点共享、无按用户吊销、无并发会话上限 |
| 授权 | 3 角色 / 8 权限矩阵，默认拒绝 | 无资源级（策略/主机）细粒度授权、无审批流（双人复核） |

### 1.2 传输与接口（现状 L2）

- TLS 1.3 下限已由 `management.TLSConfig` 单点强制，并有 archtest 反例测试；
- 缺口：证书只能启动时传文件（无热加载）、无 mTLS（agent/控制台双向认证）、无请求体 schema 版本协商、无 API 版本弃用策略。

### 1.3 持久化与高可用（现状 L0）

- 只有 `MemoryStore`；重启即丢用户、策略、审计链，`serve` 自己也打了 WARN；
- 缺口：PostgreSQL 实现（`Store` 端口已定义）、事务边界（策略+版本+状态原子）、
  多节点会话共享、审计链锚定（每日根哈希外送 WORM/SIEM）、备份/恢复演练。

### 1.4 数据面能力（现状 L1）

| 能力 | 现状 | 企业差距 |
|---|---|---|
| 五元组 + 默认拒绝 + 状态检测 | Linux 渲染已实现并用真实内核验证（L4 PASS） | — |
| 进程/用户维度 | 两侧均拒绝（fail-closed） | 需 eBPF/cgroup 与 WFP ALE_APP_ID |
| IPv6 | 显式 drop（未建模） | 需 v6 语义与双栈策略 |
| 速率/连接限制 | 无 | 需 per-source 限速、SYN/连接表保护 |
| 域名/应用识别 | 无 | 需 DNS 代理或 SNI 分类 |
| 入站 | Linux 可（规则生效）；WFP 显式全阻断 | WFP 需包层 + 重注入 |
| 转发/NAT | forward 无条件 drop | 路由场景需显式建模 |

### 1.5 观测与告警（现状 L2）

- 已有：`/api/v1/traffic`、`/api/v1/posture`、结构化日志、审计链；
- 缺口：无 Prometheus `/metrics`、无 syslog/CEF 外送、无日志留存与轮转（内存数组）、
  无告警规则与静默、无追踪（request_id 已贯通，但无 span）。

### 1.6 供应链与交付（现状 L1）

- 文档声称 G4（SBOM + cosign + 来源证明），CI 实际只跑 build/test/fuzz/覆盖率；
- 缺口：SBOM 生成、制品签名与验签、SLSA 证明、依赖锁定（当前零依赖，反而是优势）、
  安装包（deb/rpm/MSI）、升级与回滚、服务单元与最小权限（capabilities/seccomp）。

### 1.7 运维与支持（现状 L1）

- 无配置文件（只有命令行 flag）、无 `/healthz`、无诊断包、无版本端点、无灰度下发、无容量规划文档。

## 2. 实施路线（按依赖排序）

### P0 —— 没有这些不能叫"落地"

| # | 任务 | 落点 | 验收证据 |
|---|---|---|---|
| P0-1 | PostgreSQL Store（含事务化策略+版本+状态、审计链追加） | `internal/management/store.go` 新实现 | storeContract 全绿；断电重启后审计链 `ok` 且条数不回退 |
| P0-2 | 用户与角色管理 API（CRUD + 禁用 + 角色变更即时生效） | `handlers_users.go` + RBAC | 新增 `TestRoleChangeTakesEffectImmediately`；审计行含 actor |
| P0-3 | 会话外置 + 按用户吊销 | `SessionStore` 实现 | 多实例登录同一会话可读；吊销后旧 token 立即 401 |
| P0-4 | 审计链每日根哈希外送（SIEM/WORM）与验签 | `audit.go` + exporter | 篡改中间/尾部行均被 `/audit/verify` 与外部锚点双重发现 |
| P0-5 | 安装与升级（deb/rpm/MSI + systemd unit + 最小权限） | 新 `packaging/` | 干净主机一条命令安装、升级、回滚；服务以非 root + capabilities 运行 |
| P0-6 | `/metrics`（Prometheus）与 `/healthz` | `management` | 抓取到 posture/traffic/gate 指标；K8s 探针可用 |

### P1 —— 生产稳定性

| # | 任务 | 说明 |
|---|---|---|
| P1-1 | Agent 传输层（mTLS + 双向认证 + 心跳 + 指令队列） | 打通"管理面 → 真实主机"的最后一公里 |
| P1-2 | WFP 驱动补 Snapshot/Watchdog/InstallFilters IOCTL + HLK | 让 Windows 侧从"骨架"变成"可测" |
| P1-3 | 策略灰度（按标签分批 + 失败自动停止） | 复用 `targetAgents` 与 auto-rollback |
| P1-4 | 限速/连接数保护（nft set + meter） | 抗 SYN 洪泛与连接表耗尽 |
| P1-5 | 日志留存（SQLite/PG 分区 + 轮转 + 导出） | 现在日志在内存里，重启即失 |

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
| 运行期最小权限 | ✅ | `packaging/crossguard.service` + `TestSystemdUnitIsLockedDown` |
| 数据面抗滥用 | 🟡 四条基线（invalid 丢弃 / SYN 200每s / 按源新建 50每s / 按源并发 200），Kali `nft -c` 全部通过 | `b455be7` `f3a7707` `f147e2a` |
| 基线 vs 指纹 | ✅ 决策：不进入共享指纹（ADR-0005），archtest 强制 | `9d38581` |
| WFP 侧等价限速 | ⏳ P1 | 需驱动内 token bucket；未实现，已记为已知差异 |
| PostgreSQL 后端 | ⏸ 环境阻塞 | 需驱动或实例（见 ADR-0004） |
