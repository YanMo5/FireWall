# CrossGuard 文件地图

- 状态：索引 v1（2026-11-19），与当前工作树一致（`go test ./...` 14 包全绿时的快照：
  `cmd/serverfw` + 13 个 `internal` 包）
- 定位：**索引，不是规范**。优先级：代码 > `AI_CONTEXT.md` > `docs/*.md` > 本文件
- 守护：`internal/archtest/map_test.go` 的 `TestFileMapListsExistingFiles` —— 第 3 节出现的
  每个路径必须真实存在（支持 `*` 通配且至少命中一个文件）；删文件不改地图即 CI 失败，
  防止地图腐烂成"历史遗迹"

## 1. 按任务查表

| 我要做的事 | 先读 | 再读 |
| --- | --- | --- |
| 改策略模型 / 校验 | 3.2 | `docs/policy-engine.md` |
| 改服务器侧能力（服务目录/管理口/暴破封禁） | 3.2、3.6、3.8 | `docs/server-firewall.md` |
| 改编译产物 | 3.3、3.4 | `docs/policy-engine.md` |
| 改安全下发流程 | 3.5 | `AI_CONTEXT.md` 7、12.2 |
| 改 nft 渲染 / 回滚 / 健康检查 | 3.6 | `docs/linux-agent.md` 5、11 |
| 改 WFP 驱动 | 3.12 | `docs/wfp-driver.md`、`docs/adr/0002-wfp-pend-operation-rundown.md` |
| 改管理面 API | 3.8 | `docs/management-api.md`、`docs/adr/0003-management-apply-orchestration.md` |
| 跑门禁 / 看证据 | 3.14、4 | `docs/test-plan.md`、`docs/release-gates.md` |
| 做失效注入 | 3.14、5 | `docs/failure-injection.md` |
| 新增或删除文件 | 6 | 本文件 3 必须同步 |

## 2. 顶层目录职责

| 路径 | 职责 | 一句话说明 |
| --- | --- | --- |
| `.github/workflows/` | CI 流水线（linux / coverage / windows 三个 job） | 禁门禁软化，受 `TestNoSuppressedCIGates` 守护 |
| `cmd/serverfw/` | 操作员 CLI 与 `serve` | 唯一允许 bind socket 的入口，且到不了 `ApplyPolicy` |
| `internal/policy/` | 统一策略模型与校验 | 平台无关，不 import 任何引擎 |
| `internal/compiler/` | 策略到平台产物的编译 | 单一入口，Linux/Windows 双目标 |
| `internal/backends/` | nft / WFP 参考模型 | 纯语义模拟，不做 IO |
| `internal/platform/` | DataPlane 抽象 + 安全下发状态机 | 红线：全仓只有这里能调 `ApplyPolicy` |
| `internal/agent/linux/` | nftables 数据面 | 全仓唯一允许 shell out 的包 |
| `internal/agent/windows/` | WFP 数据面用户态 | 经 IOCTL 访问驱动，不直接摸内核 |
| `internal/api/` | REST API + 内嵌看板 | Store 为内存实现，重启丢策略与审计 |
| `internal/semantic/` | 跨平台语义契约与差分矩阵 | fixture 驱动，G3 的证明来源 |
| `internal/compliance/` | 23 项服务器安全基线与策略审计 | 状态必须是运行事实，外部能力标 external |
| `internal/audit/syslog/` | 审计行 syslog/CEF 外送（UDP/TCP/TLS 1.3；TLS 支持私有 CA/mTLS） | 本地链是系统记录，外送失败不能阻塞请求；逐条同步 dial，无队列/重试 |
| `internal/metrics/` | 计数器采样 | 纯函数，nft 读入由调用方负责 |
| `internal/archtest/` | 架构与文档红线测试 | 静态约束（代码 + 文档双重守护） |
| `drivers/wfp/` | WFP callout 驱动（C） | 需 WDK，未在本机构建 |
| `schemas/`、`examples/` | JSON Schema 与示例策略 | CI 用 examples 作为发布门禁 |
| `docs/`、`docs/adr/` | 设计、测试、发布、注入、决策记录 | 守护关系见第 4 节 |

## 3. 逐文件说明

列含义：**文件** → 它负责什么；**不读会踩的坑** → 改它时最容易破坏的约束。

### 3.1 `cmd/serverfw/` —— 操作员 CLI

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `cmd/serverfw/main.go` | 进程入口、子命令分发、`usage` 文本、退出码 0/1/2/3 | 新增子命令必须同时改 `usage` 与退出码常量；CLI 不得成为第二条 apply 路径 |
| `cmd/serverfw/validate_compile.go` | `validate` 与 `compile` 子命令 | 校验必须走 `policy` 的聚合入口，不要在这里另写一套规则 |
| `cmd/serverfw/apply.go` | `apply --dry-run` 打印完整六步计划；非 dry-run 直接 usage 错误 | 去掉 dry-run 限制等于绕过红线 1 |
| `cmd/serverfw/preflight.go` | `preflight`：校验→编译→nft/WFP 模型对照→样本/L4 检查 | CI 发布门禁跑的就是它，报错文案会出现在门禁日志里 |
| `cmd/serverfw/serve.go` | `serve`：起管理面 HTTP，TLS/监听参数、`-docker-forward`/`-allow-loopback` 主机共存开关 | 唯一 bind socket 的命令，权限与 TLS 下限由此处决定；本地 agent 的 rollback timer 需要 system manager 权限 |
| `cmd/serverfw/monitor.go` | `monitor`：轮询管理面，表格输出策略版本与漂移 | 它是人工巡检工具，不是调度器；漂移告警仍需外部触发 |
| `cmd/serverfw/backup.go` | `backup`：加载 `store.json`、校验审计链/链头见证后写出 0600 备份副本及 `.audit-head`，报告 SHA-256 | 校验失败必须非零退出且不写文件；恢复是停服替换 store 与见证，不做在线恢复接口 |
| `cmd/serverfw/release_check.go` | `release-check`：校验 G4 六项证据（SBOM/cosign/provenance/安装包驱动/依赖/漏洞）并输出 PASS/BLOCKED | 不能替代 cosign/slsa-verifier 的密码学验签；缺任何一项即阻断发布；不得把本地构建当 GitHub 证据 |
| `cmd/serverfw/audit_seal.go` | `audit-seal`：为旧数据目录补写审计链头见证（`store.json.audit-head`），已有见证不覆盖 | 只允许缺失见证时迁移；已存在但不匹配必须拒绝，不能靠覆盖掩盖回滚 |
| `cmd/serverfw/logingest.go` | journald nft 日志消费者：批量 `AppendLogs`，500ms/256 行 flush；流关闭自动重连 | 只消费 `CG policy=...` 内核行；批量失败丢弃并告警，不阻塞管理面 |
| `cmd/serverfw/logingest_test.go` | 模拟 journald 流结束/重连，验证第二段日志进入 store | 不覆盖真实 journald 权限/轮转 |
| `cmd/serverfw/serve_tls_test.go` | syslog TLS CA/client cert 与非法 PEM 分支 | 不覆盖真实 SIEM 证书链 |
| `cmd/serverfw/*_test.go` | `main`、`validate`、`compile`、`apply`、`preflight`、`serve`、`monitor` 的单测 | 断言 CLI 行为等价于断言契约，改文案要同步测试 |

### 3.2 `internal/policy/` —— 统一策略模型

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/policy/model.go` | `apiVersion`/`kind`/`spec` 类型定义、规则与端点结构 | 加字段必须同步 `schemas/firewall-v1.schema.json` 与语义测试 |
| `internal/policy/service.go` | 服务器服务目录（ADR-0006 S2）：`Service` 类型、L1 校验、`Expanded()` 展开为入向 allow 规则 | 展开结果必须参与 L2／L3／编译；改了展开规则等于改指纹 |
| `internal/policy/management.go` | 声明式管理通道（ADR-0006 S1）：`ManagementEndpoint`、编译期锁死检测、监听端口预检 | 声明了却不可达必须阻断；不要放宽成 warning |
| `internal/policy/address.go` | 地址解析（IP、CIDR、host、前缀优先级） | 前缀优先级的判定顺序是契约用例之一，改了要跑 G3 |
| `internal/policy/port.go` | 端口与端口范围解析 | `uint16` 上界与 `0-65535` 边界有专门拒绝用例 |
| `internal/policy/validate.go` | 校验入口，聚合 schema 与语义两层 | 外部只应调用这里，不要直接调 schema 层 |
| `internal/policy/validate_schema.go` | 基于 JSON Schema 的结构校验 | schema 与 Go 类型必须一一对应，否则出现"文档过、代码崩" |
| `internal/policy/validate_semantics.go` | 语义校验（方向展开、空规则、矛盾端点） | 报错码被矩阵与拒绝用例引用，改文案会连带失败 |
| `internal/policy/*_test.go` | 地址/端口、schema、语义、聚合、fuzz（`FuzzParseAddress`）用例 | fuzz 种子入库后才能复现历史崩溃 |

### 3.3 `internal/compiler/` —— 策略编译

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/compiler/compiler.go` | 把已校验策略编译成平台产物（nft 脚本 / WFP filter 计划），双目标 | 编译不做校验；调用方必须先 `policy` 校验，否则非法策略会被"编译成功" |
| `internal/compiler/compiler_test.go` | 双目标编译、产物形状与确定性 | 产物哈希被指纹与漂移检测依赖，非确定性会让 drift 误报 |

### 3.4 `internal/backends/` —— 参考模型

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/backends/nftables/nftables.go` | nftables 规则的**参考模型**：按语义判定"某包会命中哪条规则" | 它是判定器不是渲染器；渲染在 `internal/agent/linux/render.go` |
| `internal/backends/nftables/nftables_test.go` | 参考模型的语义用例 | 改了判定语义要同步 `internal/semantic` 的对照结论 |
| `internal/backends/wfp/wfp.go` | WFP callout 的参考模型（ALE 层 filter 判定顺序） | 与 nft 模型必须同结论，否则 G3 差分立刻失败 |
| `internal/backends/wfp/wfp_test.go` | WFP 侧语义用例 | —— |

### 3.5 `internal/platform/` —— 安全下发状态机（红线所在）

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/platform/dataplane.go` | `Target`、`DataPlane` 接口、`SafetyTicket` 定义与包级说明 | 红线 1 的两道防线（运行时票据 + 静态扫描）都写在这里的注释里 |
| `internal/platform/engine.go` | `Engine.Apply` 编排：prepare→apply→probe→confirm/abort；`Probe` 注入 | 探针必须来自数据面之外，禁止在 Agent 内部自测可达性 |
| `internal/platform/guard.go` | 票据公证 `notarize`、`ErrApplyWithoutArm`、错误分类与告警 | 手工构造的票据必须被拒；放宽这里是最高危改动 |
| `internal/platform/apply.go` | 六步执行器：拒绝跳过任何一步 | 顺序是 G1 的核心，`Confirm` 早于 `Probe` 会被拒 |
| `internal/platform/traffic.go` | 单次采样线格式（接口计数 + 规则命中） | 与 `Stats` 语义不同：Stats 回答"是否已加载"，Traffic 回答"正在过什么" |
| `internal/platform/engine_test.go` | 编排、探测失败、确认失败（`ErrConfirmFailed`）用例 | —— |
| `internal/platform/guard_test.go` | 票据校验、越权调用、错误分类 | 静态那半在 `internal/archtest/arch_test.go` |

### 3.6 `internal/agent/linux/` —— nftables 数据面

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/agent/linux/plane.go` | `NftPlane` 实现：六步的 Linux 侧动作与命令执行器 | 全仓唯一允许 shell out 的包，导出它等于放开红线 |
| `internal/agent/linux/prepare.go` | `PrepareSafeApply`：写 `candidate.nft`／`rollback.nft`、`nft --check` 预验、`systemd-run --unit=nft-rollback --on-active` | 必须先武装 timer 再加载候选；顺序反了会留下无人回滚的窗口 |
| `internal/agent/linux/render.go` | nft 产物渲染、`cgmeta` 指纹注释、`rollback.nft` 的"作用域原子恢复"写法；显式 `AllowLoopback`/`DockerForward` 规则 | `rollback.nft` 只重建 `table inet cg`，**不**覆盖 `filter` 表（决定了 FI-03 的注入方式）；Docker 规则只放行 bridge，Docker 自身 filter 仍生效 |
| `internal/agent/linux/persist.go` | `ConfirmApply` 的 boot 持久化：stage `applied.nft.next` + SHA-256、disarm 后 promote | 只持久化已确认 candidate；Abort 清理 pending，Rollback 清理 applied |
| `internal/agent/linux/journal.go` | `journalctl -k -f` nft 日志源；解析 `CG policy/version/rule` 与 SRC/DST/DPT | 只解析本产品前缀；journald 不可用时不伪造日志 |
| `internal/agent/linux/journal_test.go` | 内核日志前缀/包字段解析回归 | 不覆盖真实 journald 权限/轮转 |
| `internal/api/filestore_logs_test.go` | FileStore 日志批量合并/延迟快照回归 | 不覆盖磁盘满/进程崩溃丢最后 2 秒日志 |
| `internal/agent/rpc/` | 无第三方依赖的最小 unary gRPC（HTTP/2 framing）+ mTLS；agent 外联长轮询 `Pull`/`Push`；`OutboundProxy` 实现 `platform.DataPlane` | 不是 grpc-go/protobuf 生成服务；JSON payload；`StreamLogs` 未实现；远程 agent 证书/监听仍需部署参数 |
| `internal/agent/rpc/protocol.go` | gRPC length-prefix frame、`RemoteError` 稳定 code | 压缩帧不支持；单帧上限 8 MiB |
| `internal/agent/rpc/tls.go` | 进程内 CA/server/client 证书，TLS 1.3 + mTLS | 仅单节点临时身份；远程 agent 必须用部署 CA |
| `internal/agent/rpc/server.go` | agent 侧命令执行器：`invoke` 把 Pull 命令落到本地 plane | 不再有第二个 HTTP 监听路径 |
| `internal/agent/rpc/client.go` | HTTP/2 gRPC 客户端，读取 trailer 状态 | 依赖 `net/http` 的 h2，不依赖第三方 gRPC |
| `internal/agent/rpc/outbound.go` | agent 主动 dial 的 mTLS Pull/Push 长轮询；`OutboundProxy` | 单节点闭环已打通；远程 agent 监听/证书仍需部署 |
| `internal/agent/rpc/rpc_test.go` | frame、mTLS、H2、外联 DataPlane 回归 | 不能替代真实跨主机网络分区测试 |
| `internal/agent/linux/ops.go` | 阶段动作：加载候选（步骤 4）、探测、中止、确认 | 无票据必须拒绝执行；Confirm 前要复查 timer 仍武装 |
| `internal/agent/linux/check.go` | `HealthCheck`、`CheckDrift`、L4 dry-run（`nft --check`）证据 | 漂移判定只信 `cgmeta` 指纹；无 marker 必须报 drift |
| `internal/agent/linux/state.go` | 产物路径与 `session` 状态（固定文件名是给 runbook 用的） | 改成带版本号的文件名会让 runbook 失效 |
| `internal/agent/linux/traffic.go` | 采集 `/proc/net/dev` 与 `table inet cg` 的规则计数 | 计数是累计值，比率需时间窗 |
| `internal/agent/linux/*_test.go` | 状态机、安全（`safety_test.go`）、渲染、健康检查、集成、fuzz、流量 | `safety_test.go` 是回滚协议的主要证据来源，别为了改一个断言而放宽它 |

### 3.7 `internal/agent/windows/` —— WFP 数据面用户态

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/agent/windows/plane.go` | `WfpPlane` 实现：事务式提交、确认、回滚 | 语义必须与 `NftPlane` 一致，否则 G3 差分失败 |
| `internal/agent/windows/prepare.go` | 校验驱动可切换、快照现有 filter、准备回滚 | 快照缺失时不得进入 apply |
| `internal/agent/windows/ops.go` | 探针、事务、确认等动作的 Windows 侧实现 | 管理可达性探测是"agent 侧的一半"，仍需外部探针配合 |
| `internal/agent/windows/*_test.go` | 协议与状态机用例（不触内核） | 内核行为只能由 FI-06／FI-07 在目标机证明 |
| `internal/agent/windows/wfp_spec.go` | 策略规则 → 用户态 WFP 过滤器（方向/地址/端口/默认动作/权重）与持久化状态；跨平台纯逻辑 | 方向映射错误会让入向/出向规则装反；IPv6 必须显式阻断 |
| `internal/agent/windows/wfp_windows.go` | 通过 fwpuclnt.dll 的 FwpmEngineOpen0／事务／FilterAdd／删除实现 DriverClient；用户态看门狗与回滚文件 | 非管理员必须在打开时明确失败；进程崩溃后靠 rollback.json 恢复 |
| `internal/agent/windows/wfp_other.go` | 非 Windows 平台的显式拒绝桩 | Linux CI 必须还能编译整个 cmd |

### 3.8 `internal/api/` —— 管理面 REST API

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/api/models.go` | `Role`/`Permission`、`Agent`、`PolicyStatus` 等领域类型 | 状态迁移表 `canTransition` 决定 409 语义，改它等于改 API 契约 |
| `internal/api/store.go` | Store 侧的过滤与分页类型（`PolicyFilter`/`LogFilter`/`AuditFilter`） | 分页游标是不透明串，改编码要让旧客户端仍可用 |
| `internal/api/memstore.go` | 内存 Store 实现（策略/日志/审计/游标） | **重启即丢**，这是 FI-04 里"离线期审计缺失可接受"的前提 |
| `internal/api/server.go` | `Server` 组装、`DataPlaneProvider` 注入 | 注入点决定了测试能否用假数据面 |
| `internal/api/routes.go` | 路由表与每条路由的权限元数据 | 新增路由必须在此声明权限，否则 RBAC 测试不留痕 |
| `internal/api/middleware.go` | 请求上下文身份与公共中间件（含 HSTS/CSP/COOP/CORP/Permissions-Policy/noindex 安全头） | 新增响应头必须同步 `ui_security_test.go` 的基线断言 |
| `internal/api/middleware_auth.go` | 会话鉴权 + CSRF 校验（cookie 与 header 两条来源） | 跳过 CSRF 的路径等于打开跨站下发 |
| `internal/api/auth.go` | 口令哈希（PBKDF2-SHA256）、会话存储 | 降低迭代次数或换算法会破坏既有口令 |
| `internal/api/rbac.go` | 角色到权限矩阵 `Matrix`/`Can` | 矩阵是 G1 与安全审计的证据，收紧容易放容易 |
| `internal/api/ratelimit.go` | 令牌桶限流 | 限流过松等于给暴力破解开门 |
| `internal/api/login_guard.go` | 登录失败计数与锁定 | 锁定策略要可观测，否则锁死管理员 |
| `internal/api/audit.go` | 审计条目、哈希链 `sealAudit`、`VerifyChain` | 链断开是事故；改动字段顺序会全链失配 |
| `internal/api/audit_anchor.go` | 审计链头见证 `store.json.audit-head`：HMAC（`CROSSGUARD_AUDIT_KEY`）、seq/hash/entries 一致性校验 | 缺见证拒绝加载；MAC 头不得静默降级；`audit-seal` 负责一次性迁移 |
| `internal/api/apply.go` | 下发编排：`engineFactory`、按 Agent 加锁（`keyedMutex`） | 单飞锁缺失会导致同主机并发下发 |
| `internal/api/validate.go` | 下发前门禁 `runGates`（schema/语义/编译/矩阵）与规范化 JSON | 门禁只放行"编译与矩阵都 OK"的策略 |
| `internal/api/errors.go` | 统一错误码与响应形状 | 错误码是 API 契约，CLI 与测试都按码断言 |
| `internal/api/posture.go` | `GET /agents/{id}/posture`：健康与姿态汇总 | 它跑的是真实健康检查，别在测试里期待"总是绿" |
| `internal/archtest/fingerprint_scope_test.go` | 证明 Fingerprint 不引用平台基线（ADR-0005） | 删除即失去约束 |
| `internal/archtest/hardening_test.go` | 静态证明：每个 ApplyPolicy 首句必须是票据门禁；单元文件必须保持加固 | 不满足即构建失败 |
| `internal/api/store_contract_test.go` | 后端无关的 Store 契约测试（内存 / 文件各跑一遍） | 新后端必须加一行进 backends 并通过，否则不许合并 |
| `internal/api/filestore_store.go` | 单机持久化 Store：每次写成功后原子落盘 | 先改内存再落盘；落盘失败必须报错，不能假装成功 |
| `internal/api/filestore.go` | 状态快照：原子落盘（temp+fsync+rename）、加载校验（链 + `seq` 尾部一致性）、策略/版本 document 与 validation 落盘 | 快照损坏/截断必须拒绝加载；策略 head 文档不能因重启丢失 |
| `internal/api/handlers_hardening.go` | `GET/PUT /api/v1/hardening`：读取与修改防护档，关闭项写审计 | 改动必须留 `disabled` 清单，不能只记录“更新了” |
| `internal/api/hardening.go` | 主机级加固档：默认全开、校验、可关闭项清单 | 关闭任何一项都必须留痕；默认值即安全基线 |
| `internal/api/handlers_users.go` | 身份面：用户 CRUD、禁用、吊销会话 | 改角色/禁用会吊销会话；最后一个管理员不可删除或降级 |
| `internal/api/metrics.go` | `GET /api/v1/metrics`（Prometheus）、`/healthz`、`/readyz` | 指标与姿态共用 `buildPosture`，两者不允许给出不同结论 |
| `internal/api/traffic_overview.go` | 流量总览聚合接口 | 采样是累计值，聚合要带时间窗 |
| `internal/api/exposure.go` | `GET /api/v1/exposure`：从**已确认**版本投影服务暴露面与汇总 | 草稿不得出现在暴露面；读取失败必须是一行 error，不能渲染成“无暴露” |
| `internal/api/baseline.go` | `GET /api/v1/baseline`：23 项状态 + 策略审计发现 | 状态来自运行事实；“需外接”不得写成“已落实” |
| `internal/api/protection.go` | 23 个防护模块目录：状态、证据哈希、人工复核状态、逐模块复核清单 | 自动状态不能被人工确认改写；证据变化必须变 stale |
| `internal/api/handlers_protection.go` | 模块列表/详情/人工复验队列/提交复核；复核写审计 | 复核绑定证据哈希；off 不可确认；说明至少 12 字符 |
| `internal/api/ops.go` | `GET /api/v1/ops/summary`：安全评分、机群计数、基线/暴露面汇总、防护状态与排序告警 | 评分与告警排序是服务端契约；前端不再自行拼一份 |
| `internal/api/rule_audit.go` | `GET /api/v1/rules/audit`：0 命中规则审计 | 无采样/无计数时返回 note，不能把不可观测当作“全部未命中” |
| `internal/api/handlers_policy.go` | 策略 CRUD 与版本 | 版本单调性在 store 层强制，别在 handler 里绕过 |
| `internal/api/handlers_apply.go` | validate／dry-run／apply 三个端点 | apply 响应码（409/423 等）是 FI-04 的判据来源 |
| `internal/api/handlers_agents.go` | Agent 列表、统计、漂移报告 | `/drift` 是拉取式，无调度器 |
| `internal/api/handlers_auth.go` | 登录、登出、会话查询 | —— |
| `internal/api/handlers_logs.go` | 日志与审计查询（过滤、desc seq 游标、NDJSON 导出、时间参数解析） | 导出上限 10000 行；时间窗缺省值影响证据可追溯性 |
| `internal/api/ui.go` | 内嵌看板的注册与静态资源服务 | 看板不含会话数据，故不鉴权；别往里塞敏感信息 |
| `internal/api/ui/index.html` | 运维视图骨架：登录页 + 侧栏固定页 + 23 个动态防护模块页 + 人工复验页；评分环、四层防线、KPI、图表、可搜索表格、详情抽屉与确认抽屉 | 新增页面必须同步 `app.js` 的 `PAGE_META` 与导航按钮；不得写内联事件属性（CSP 与 `ui_security_test.go` 双重禁止） |
| `internal/api/ui/app.js` | 运维视图前端：hash 路由、可见性暂停/失败退避轮询、评分环、图表悬停、筛选与搜索、防护阈值编辑、关闭防护二次确认、CSRF 头、Bearer 环回回退 | 详情接口只在对应页打开时拉取；`innerHTML` 禁用，所有服务端字符串走 `textContent`；防护关闭必须先确认 |
| `internal/api/ui/app.css` | 深色运维主题：玻璃卡片、评分环、四层防线、图表、表格、抽屉、移动端侧栏与 3/2/1 列 KPI 断点 | 状态色只表达运行事实，不能用装饰色掩盖 off/unknown；动效必须受 `prefers-reduced-motion` 约束 |
| `internal/api/*_test.go` | 加固（`hardening_test.go`）、路由、服务端、内存 Store | `hardening_test.go` 覆盖 TLS 下限、鉴权、CSRF，改中间件必须跑它 |

### 3.9 `internal/semantic/` —— 跨平台语义契约（G3 的证据来源）

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/semantic/semantic.go` | 契约类型：用例、预期判定、分歧声明 | 契约是"两个平台必须同结论"的定义处 |
| `internal/semantic/fixture.go` | fixture 加载（含 `testdata` 内 JSON） | fixture 改了等同改契约，必须两侧同时过 |
| `internal/semantic/compare.go` | 全量对照：逐用例双目标编译并比对判定 | 必须拒绝未声明的分歧（带 tracking 才可豁免） |
| `internal/semantic/matrix.go` | 差分抽样矩阵（IPv4 五元组空间） | 抽样种子固定，随机化会破坏可复现 |
| `internal/semantic/*_test.go` | 契约、矩阵、对照、拒绝用例、fixture 错误、bench、fuzz | `TestCompareRejectedCases` 等是 G3 的直接证据 |
| `internal/semantic/testdata/` | 契约 fixture 与矩阵用例 | 只增不改语义；改语义要新用例 + 说明 |

### 3.10 `internal/metrics/` —— 计数器采样

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/metrics/traffic.go` | 解析 `/proc/net/dev` 与 nft JSON，算速率 | 本包不 shell out：命令执行只属于 `internal/agent/linux` |
| `internal/metrics/traffic_test.go` | 解析与速率用例（fixture 路径注入） | —— |

### 3.11 `internal/archtest/` —— 架构与文档红线

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/archtest/arch_test.go` | 静态红线：只有 `platform` 能调 `ApplyPolicy`、只有 `internal/agent/linux` 能 exec、源码不得出现 `flush ruleset`、平面包互不 import、TLS 下限、无 `replace` 指令 | 这些是"未来的人重新引入捷径"的唯一防线，不要为促成合并而放宽 |
| `internal/archtest/plan_test.go` | 守护 `docs/test-plan.md`：每条 TC 有真实测试或标 `未闭环`、FI-1…FI-6 四要素齐全、引用的测试必须存在 | 引用不存在的测试会直接失败 |
| `internal/archtest/release_test.go` | 守护 `docs/release-gates.md`（14 条 RG、状态枚举只有两种、证据路径）+ `TestNoSuppressedCIGates`（CI 不得出现 `continue-on-error`、真值短路、`set +e`） | 门禁"软化"会导致发布文档与实现脱节 |
| `internal/archtest/failure_test.go` | 守护 `docs/failure-injection.md`：8 张卡 7 列齐全、证据列指向 `evidence/`、判据禁"预期正常"、卡必须映射到 13.3 与 G2 | 删卡而散文仍提到会被抓出 |
| `internal/archtest/map_test.go` | 守护本文件：§3 的路径必须存在（glob 至少命中一个），且 `cmd/`、`internal/` 下的每个 `.go` 必须被列出 | 新增源码文件而不更新 §3 会失败 |

### 3.12 `drivers/wfp/` —— WFP callout 驱动（C，需 WDK）

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `drivers/wfp/cgcallout.h` | 共享定义：IOCTL 码、状态结构、pool tag、故障注入参数 | 改 IOCTL 结构等于改用户态 ABI，必须同步 `internal/agent/windows` |
| `drivers/wfp/cgdriver.c` | `DriverEntry`、设备与 `FWPM_SESSION_FLAG_DYNAMIC` 会话、IOCTL 分发、卸载 drain | 去掉 DYNAMIC 会话会让重启后残留 filter（FI-06 直接失败） |
| `drivers/wfp/cgclassify.c` | ALE 分类回调：判定放行/阻断，并把待定操作登记进 pending 表 | 判定必须 fail-closed，超时路径不能"默认放行" |
| `drivers/wfp/cgpend.c` | pending 表、`flowDeleteFn` 关联、Rundown Protection、`FwpsCompleteOperation0` 的**唯一**出口 | 在 flowDeleteFn 之外补第二次 complete 就是 UAF（AI_CONTEXT 13.3 第 6 项的根因） |
| `drivers/wfp/cglog.c` | ETW 事件（`cg.pend.*`、`cg.drain.*`） | 事件是 FI-06／FI-07 的唯一判据来源，字段改名等于让证据失效 |
| `drivers/wfp/cgcallout.inf` | 安装 INF | 需 InfVerif + Inf2Cat + WHCP 签名；本机未验证 |
| `drivers/wfp/cgcallout.vcxproj` | WDK 工程文件 | 产物体积与 `/drivers/wfp/build/` 已被 `.gitignore` 排除 |

### 3.13 `schemas/` 与 `examples/`

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `schemas/firewall-v1.schema.json` | 策略 v1 的 JSON Schema | 与 `internal/policy/model.go` 必须镜像，否则"文档过、代码崩" |
| `examples/edge-web.json` | 边缘 Web 场景示例策略 | CI 用它与 `linux-baseline.json`、`server-web.json` 跑 `preflight` 作为发布门禁 |
| `examples/linux-baseline.json` | 最小可用 Linux 基线 | 同上；改示例等于改门禁输入 |
| `examples/server-web.json` | 服务器防火墙示例：服务目录 + 声明式管理通道 + 最小出向规则 | 它是 S1/S2 的端到端样例；删掉 console 服务会触发 management_lockout，这正是它想证明的 |
| `examples/edge-web.yaml` | 同一场景的 YAML 表达 | YAML 不是权威格式，转换由 CLI 处理 |

### 3.14 `docs/` 与 `docs/adr/`

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `docs/policy-engine.md` | 策略模型、校验、编译、指纹设计 | 与 `internal/policy`、`internal/compiler` 同步演进 |
| `docs/linux-agent.md` | nftables 数据面：六步、状态机、产物文件、风险清单 | FI-01／FI-02／FI-03 的判据都引用它的章节号 |
| `docs/management-api.md` | REST 契约（端点、错误码、RBAC、审计） | 改 API 必须同时改它，否则契约漂移 |
| `docs/wfp-driver.md` | 驱动架构、pending 竞态、构建与签名、F1-F7 注入场景 | FI-06／FI-07 的步骤来自这里 |
| `docs/test-plan.md` | 测试分层、执行矩阵、TC 表、FI-1…FI-6、G1-G4 证据现状、缺口清单 | 受 `plan_test.go` 守护；引用测试必须真实存在 |
| `docs/failure-injection.md` | 8 张失效注入实验卡（7 列）+ 13.3 覆盖 + G2 对应 + 证据规范 + 执行纪律 | 受 `failure_test.go` 守护；编号 FI-01…FI-08 与 test-plan 的 FI-1…FI-6 一一对应 |
| `docs/release-gates.md` | G4 发布门禁：14 条 RG、P0/P1 漏洞门限、失败处置、回滚包与演练、证据归档 | 受 `release_test.go` 守护；状态只允许 `未闭环`／`已闭环` |
| `docs/file-map.md` | 本文件：文件地图与变更影响矩阵 | 受 `map_test.go` 守护；§3 的路径必须存在 |
| `docs/server-firewall.md` | 服务器防火墙定位、S1-S6 能力状态、服务目录/管理口/暴破封禁运维手册 | 与 ADR-0006 同步；未实现的能力必须明写“未闭环”，不得暗示已具备 |
| `docs/security-baseline.md` | 23 项检查单逐项映射：本仓库实现到哪、证据在哪、哪些必须外接；`GET /api/v1/baseline` 的判据 | 逐项结论必须与 `internal/compliance` 和面板一致；外部能力不得写成已实现 |
| `docs/windows-dataplane.md` | Windows A 路线（用户态 WFP）：架构、规则映射、回滚/崩溃恢复、能力边界与未验证项 | 未验证的真实 WFP 写入不得写成可用；B 路线仍在内核 |
| `docs/adr/0007-wfp-filter-abi.md` | B 路线 ADR：过滤器管理 IOCTL v3、快照/看门狗/事务、失败语义与出口条件 | 未构建/未签名的驱动不得标为可用；ABI 只追加不改旧布局 |
| `docs/adr/0002-wfp-pend-operation-rundown.md` | ADR：pending 操作与 Rundown Protection 的决策记录 | 改驱动同步逻辑前必须读，否则会重走已被否决的方案 |
| `docs/adr/0003-management-apply-orchestration.md` | ADR：管理面下发编排（锁、票据、错误码）的决策记录 | 同上（注：无 ADR-0001，编号从 0002 起是事实） |

### 3.15 根文件与 CI

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `AI_CONTEXT.md` | 项目宪法：红线、阶段、G1-G4 定义、13.3 验收清单、14 供应链要求 | 一切文档冲突以它为准；改它等于改验收标准 |
| `go.mod` | 模块声明，`go 1.23`，**零第三方依赖** | 加依赖必须同步 `go.sum` 与 `release-gates.md` 的 RG-06 证据 |
| `.github/workflows/ci.yml` | 四个 job：`linux`（gofmt/vet/build/race/fuzz/archtest/契约/门禁）、`supply-chain`（依赖锁定/govulncheck/gitleaks/grype）、`coverage`（≥70%/包）、`windows`（build/vet/test） | 禁门禁软化；archtest 在此作为独立步骤运行；`uses:` 必须按 commit SHA 固定 |
| `.github/workflows/release.yml` | tag/手动触发的 G4 发布：构建、SBOM、keyless cosign、SLSA provenance、漏洞扫描、`release-check`、制品上传 | 缺六项证据即失败；Windows MSI/驱动证据由独立 `windows-evidence` run 提供；不得用本地自签密钥替代 OIDC |
| `scripts/release/*` | build/SBOM/sign/vuln/verify/rollback/Windows 校验脚本与 G4 README | 签名脚本只在 GitHub Actions 运行；SBOM/漏洞工具缺失必须失败；`release-check` 不做密码学验签 |
| `CHANGELOG.md` | 版本变更与已知限制；G4 要求含 `## [v<ver>]` 段落 | 安全相关改动与未闭环项必须写清，不能只写功能 |
| `.gitignore` | 构建产物、本地运行产物、驱动产物 | `candidate.nft`／`rollback.nft` 被排除是有意的：它们描述某台主机的实时状态 |
| `.gitattributes` | 统一 LF 换行与二进制判定 | 去掉会让 gofmt 在 Windows 上产生假 diff |
| `packaging/serverfw.service` | systemd 单元：非 root、能力集最小、只读根文件系统、syscall 白名单；`bootstrap.env` 提供首次启动口令，`audit.env` 可提供 `CROSSGUARD_AUDIT_KEY` | 改动必须仍通过 `TestSystemdUnitIsLockedDown`（含 `-admin-user`、`EnvironmentFile`、禁止命令行口令）；密钥文件必须在数据目录外 |

### 3.16 `internal/compliance/` 与 `internal/audit/syslog/` —— 服务器基线 / SIEM 外送

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/compliance/baseline.go` | 23 项服务器防火墙检查单的机器可评估版本：状态（enforced/partial/off/external/unknown）、证据、整改动作；策略审计（公网数据库/管理口/高危出向） | “external” 不得被改成 “enforced”；新增检查必须同时更新面板与测试 |
| `internal/compliance/*_test.go` | 23 项完整性、状态推导、策略审计用例 | 状态语义漂移会让面板谎报合规 |
| `internal/audit/syslog/syslog.go` | 审计行外送：RFC5424 与 CEF，UDP/TCP/TLS 1.3；支持私有 CA/mTLS | 本地哈希链是系统记录，外送失败不能反过来让请求失败；逐条同步 dial，无队列/重试 |
| `internal/audit/syslog/*_test.go` | 报文格式、PRI/严重级别、地址/格式拒绝用例 | 格式错误会让 SIEM 静默丢弃全部事件 |

## 4. 文档与守护测试的互锁关系

| 被守护的文档 | 守护测试 | 强制内容 |
| --- | --- | --- |
| `docs/test-plan.md` | `TestTestPlanIsEvidenceBacked` | 每条 TC 7 列且有真实测试或 `未闭环`；FI-1…FI-6 四要素；引用测试必须存在 |
| `docs/release-gates.md` | `TestReleaseGatesAreBlocking` | ≥14 条 RG、7 列、状态枚举、6 个 G4 子项全覆盖、证据路径含 `evidence/`、禁"可选/加分" |
| `.github/workflows/ci.yml` | `TestNoSuppressedCIGates` | 禁 `continue-on-error: true`、真值短路、`set +e`；扫描 0 文件即 fatal |
| `docs/failure-injection.md` | `TestFailureInjectionCardsAreComplete` | 8 卡 7 列、证据列、判据禁"预期正常"、13.3 与 G2 双向映射一致 |
| `docs/file-map.md` | `TestFileMapListsExistingFiles` | §3 出现的路径必须存在（`*` 按 glob 至少命中一个）、每行 3 列、`cmd/` 与 `internal/` 下每个 `.go` 都被列出 |
| 源码红线 | `internal/archtest/arch_test.go` 的多个 Test | ApplyPolicy 单入口、exec 仅限 `internal/agent/linux`、无 `flush ruleset`、平面隔离、TLS 下限 |

## 5. 本轮（失效注入设计）交付的四个文件

| 文件 | 变化 | 作用 | 谁依赖它 |
| --- | --- | --- | --- |
| `docs/failure-injection.md` | 新建（189 行） | 8 张实验卡的唯一权威版本：7 列卡片、预设行为、13.3 覆盖、G2 对应、证据规范、执行纪律 | 执行人照卡做实验；`release-gates.md` §7 的 `fi/` 目录按它生成 |
| `internal/archtest/failure_test.go` | 新建 | 卡集自检：列数、证据路径、禁用措辞、13.3／G2 双向映射、引用测试必须存在 | CI（`go test ./internal/archtest/`） |
| `docs/test-plan.md` | 修改 | §2 增 E14（卡集自检）、E12 指向卡集；§4 增指针并修正 FI-1（不再并入重启）与 FI-2（注入作用域）；§7 G2 行改为卡集；§8 增缺口 8（重启 fail-open） | `plan_test.go`、门禁评审 |
| `docs/release-gates.md` | 修改 | §7 证据目录增 `fi/`，并规定缺 `fi/` 即视为未做失效注入 | `release_test.go`、发布负责人 |

维护规则（两处 FI 编号不要混）：

- `docs/test-plan.md` 的 `FI-1…FI-6` 是**四要素速查版**（注入手段/观测指标/通过判据/失败回退）；
  实验卡 `FI-01…FI-08` 是**执行版**（多证据列与门禁映射，且含僵死与重启两张新增卡）。
- 两者判据冲突时以卡集为准；改卡集必须同步 §3（13.3 覆盖）与 §4（G2 对应），否则
  `TestFailureInjectionCardsAreComplete` 失败。

## 6. 变更影响矩阵（改什么 → 必须同步什么）

| 改动 | 必须同步 | 否则会怎样 |
| --- | --- | --- |
| 新增/删除/重命名文件 | 本文件 §3 | `TestFileMapListsExistingFiles` 失败 |
| 改 `internal/agent/linux/render.go` 的 `rollback.nft` 写法 | `safety_test.go`、`docs/linux-agent.md`、`docs/failure-injection.md` FI-01／FI-03 的手段 | 回滚步骤与文档不一致，现场按文档操作会失败 |
| 改 `PrepareSafeApply` 的武装顺序或 unit 名 | `plane_test.go`／`safety_test.go`、`linux-agent.md`、FI-02／FI-03 判据 | timer 名或顺序变化会让判据失去锚点 |
| 改 `internal/api/memstore.go` 为持久化 | `docs/failure-injection.md` FI-04（"离线期审计缺失可接受"的前提变了）、`management-api.md` | 判据建立在错误前提上 |
| 改驱动 pending 同步（`cgpend.c`） | `docs/adr/0002`、`docs/wfp-driver.md`、FI-07 判据 | ADR 与实际不符，评审失去依据 |
| 改 IOCTL 结构（`cgcallout.h`） | `internal/agent/windows`、`wfp-driver.md` | 用户态与驱动 ABI 不匹配 |
| 改策略模型字段 | `schemas/firewall-v1.schema.json`、`semantic` fixture、`policy-engine.md` | G3 契约与 schema 两侧分叉 |
| 改服务目录/管理通道语义 | `docs/server-firewall.md`、`internal/policy/*_test.go`、`examples/server-web.json` | S1/S2 的证明链与样例失配 |
| 改防护档字段 | `docs/management-api.md`、`docs/linux-agent.md`、`internal/api/hardening_test.go` | 快照迁移与渲染两侧分叉 |
| 改 REST 端点/错误码 | `docs/management-api.md`、`routes_test.go`、`hardening_test.go` | 契约漂移，CLI 与测试按旧码断言 |
| 改 CI 步骤或权限 | `docs/release-gates.md` RG 表、`TestNoSuppressedCIGates` | 门禁软化会被抓，但证据链会对不上 |
| 新增发布门禁项 | `docs/release-gates.md`（RG + G4 映射）、`docs/test-plan.md` §7 | G4 计数与证据目录不一致 |

## 7. 本地目录与已知不一致

| 路径 | 状态 | 说明 |
| --- | --- | --- |
| `.audit/` | 本机排除（`.git/info/exclude`），**不在** `.gitignore` | 历史审计输出与临时二进制（含 13MB exe）。换机器/新克隆没有这条排除规则，`git add -A` 可能误提交；建议加入 `.gitignore` 或删除 |
| `.cache/` | 同上 | 本地 Go 构建缓存指针（`GOCACHE` 指到这里），不属于源码 |
| `.git/` | 存在 | 当前 HEAD `ed9b3b8`（ADR-0006）；工作树上是服务器防火墙转换的改动（S1/S2/S3） |
| `evidence/` | 未创建 | 按 `test-plan.md` §9 与 `release-gates.md` §7 在实验执行时生成，不入库前先只读归档 |

已知不一致（写地图时逐条核对过，不猜测）：

1. `internal/platform/dataplane.go` 的包注释曾写 `see armguard.go`，但该文件从未存在（票据在
   `dataplane.go` 的 `SafetyTicket`，公证在 `guard.go` 的 `notarize`）。写本文件时已顺手修正注释。
2. `docs/adr/` 从 `0002` 起编号，没有 `0001`：属历史事实，不是丢失文件。
3. `docs/test-plan.md` 与 `docs/failure-injection.md` 各有一份 FI 编号体系（见 §5 维护规则），
   这是有意为之，不是重复文档。