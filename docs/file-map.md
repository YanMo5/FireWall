# CrossGuard 文件地图

- 状态：索引 v1（2026-11-19），与当前工作树一致（`go test ./...` 11 包全绿时的快照）
- 定位：**索引，不是规范**。优先级：代码 > `AI_CONTEXT.md` > `docs/*.md` > 本文件
- 守护：`internal/archtest/map_test.go` 的 `TestFileMapListsExistingFiles` —— 第 3 节出现的
  每个路径必须真实存在（支持 `*` 通配且至少命中一个文件）；删文件不改地图即 CI 失败，
  防止地图腐烂成"历史遗迹"

## 1. 按任务查表

| 我要做的事 | 先读 | 再读 |
| --- | --- | --- |
| 改策略模型 / 校验 | 3.2 | `docs/policy-engine.md` |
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
| `cmd/crossguard/` | 操作员 CLI 与 `serve` | 唯一允许 bind socket 的入口，且到不了 `ApplyPolicy` |
| `internal/policy/` | 统一策略模型与校验 | 平台无关，不 import 任何引擎 |
| `internal/compiler/` | 策略到平台产物的编译 | 单一入口，Linux/Windows 双目标 |
| `internal/engines/` | nft / WFP 参考模型 | 纯语义模拟，不做 IO |
| `internal/platform/` | DataPlane 抽象 + 安全下发状态机 | 红线：全仓只有这里能调 `ApplyPolicy` |
| `internal/linuxagent/` | nftables 数据面 | 全仓唯一允许 shell out 的包 |
| `internal/windowsagent/` | WFP 数据面用户态 | 经 IOCTL 访问驱动，不直接摸内核 |
| `internal/management/` | REST API + 内嵌看板 | Store 为内存实现，重启丢策略与审计 |
| `internal/semantic/` | 跨平台语义契约与差分矩阵 | fixture 驱动，G3 的证明来源 |
| `internal/traffic/` | 计数器采样 | 纯函数，nft 读入由调用方负责 |
| `internal/archtest/` | 架构与文档红线测试 | 静态约束（代码 + 文档双重守护） |
| `driver/wfp/` | WFP callout 驱动（C） | 需 WDK，未在本机构建 |
| `schemas/`、`examples/` | JSON Schema 与示例策略 | CI 用 examples 作为发布门禁 |
| `docs/`、`docs/adr/` | 设计、测试、发布、注入、决策记录 | 守护关系见第 4 节 |

## 3. 逐文件说明

列含义：**文件** → 它负责什么；**不读会踩的坑** → 改它时最容易破坏的约束。

### 3.1 `cmd/crossguard/` —— 操作员 CLI

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `cmd/crossguard/main.go` | 进程入口、子命令分发、`usage` 文本、退出码 0/1/2/3 | 新增子命令必须同时改 `usage` 与退出码常量；CLI 不得成为第二条 apply 路径 |
| `cmd/crossguard/validate_compile.go` | `validate` 与 `compile` 子命令 | 校验必须走 `policy` 的聚合入口，不要在这里另写一套规则 |
| `cmd/crossguard/apply.go` | `apply --dry-run` 打印完整六步计划；非 dry-run 直接 usage 错误 | 去掉 dry-run 限制等于绕过红线 1 |
| `cmd/crossguard/preflight.go` | `preflight`：校验→编译→nft/WFP 模型对照→样本/L4 检查 | CI 发布门禁跑的就是它，报错文案会出现在门禁日志里 |
| `cmd/crossguard/serve.go` | `serve`：起管理面 HTTP，TLS 与监听参数 | 唯一 bind socket 的命令，权限与 TLS 下限由此处决定 |
| `cmd/crossguard/monitor.go` | `monitor`：轮询管理面，表格输出策略版本与漂移 | 它是人工巡检工具，不是调度器；漂移告警仍需外部触发 |
| `cmd/crossguard/*_test.go` | `main`、`validate`、`compile`、`apply`、`preflight`、`serve`、`monitor` 的单测 | 断言 CLI 行为等价于断言契约，改文案要同步测试 |

### 3.2 `internal/policy/` —— 统一策略模型

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/policy/model.go` | `apiVersion`/`kind`/`spec` 类型定义、规则与端点结构 | 加字段必须同步 `schemas/firewall-v1.schema.json` 与语义测试 |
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

### 3.4 `internal/engines/` —— 参考模型

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/engines/nftmodel/nftmodel.go` | nftables 规则的**参考模型**：按语义判定"某包会命中哪条规则" | 它是判定器不是渲染器；渲染在 `internal/linuxagent/render.go` |
| `internal/engines/nftmodel/nftmodel_test.go` | 参考模型的语义用例 | 改了判定语义要同步 `internal/semantic` 的对照结论 |
| `internal/engines/wfpmodel/wfpmodel.go` | WFP callout 的参考模型（ALE 层 filter 判定顺序） | 与 nft 模型必须同结论，否则 G3 差分立刻失败 |
| `internal/engines/wfpmodel/wfpmodel_test.go` | WFP 侧语义用例 | —— |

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

### 3.6 `internal/linuxagent/` —— nftables 数据面

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/linuxagent/plane.go` | `NftPlane` 实现：六步的 Linux 侧动作与命令执行器 | 全仓唯一允许 shell out 的包，导出它等于放开红线 |
| `internal/linuxagent/prepare.go` | `PrepareSafeApply`：写 `candidate.nft`／`rollback.nft`、`nft --check` 预验、`systemd-run --unit=nft-rollback --on-active` | 必须先武装 timer 再加载候选；顺序反了会留下无人回滚的窗口 |
| `internal/linuxagent/render.go` | nft 产物渲染、`cgmeta` 指纹注释、`rollback.nft` 的"作用域原子恢复"写法 | `rollback.nft` 只重建 `table inet cg`，**不**覆盖 `filter` 表（决定了 FI-03 的注入方式） |
| `internal/linuxagent/ops.go` | 阶段动作：加载候选（步骤 4）、探测、中止、确认 | 无票据必须拒绝执行；Confirm 前要复查 timer 仍武装 |
| `internal/linuxagent/check.go` | `HealthCheck`、`CheckDrift`、L4 dry-run（`nft --check`）证据 | 漂移判定只信 `cgmeta` 指纹；无 marker 必须报 drift |
| `internal/linuxagent/state.go` | 产物路径与 `session` 状态（固定文件名是给 runbook 用的） | 改成带版本号的文件名会让 runbook 失效 |
| `internal/linuxagent/traffic.go` | 采集 `/proc/net/dev` 与 `table inet cg` 的规则计数 | 计数是累计值，比率需时间窗 |
| `internal/linuxagent/*_test.go` | 状态机、安全（`safety_test.go`）、渲染、健康检查、集成、fuzz、流量 | `safety_test.go` 是回滚协议的主要证据来源，别为了改一个断言而放宽它 |

### 3.7 `internal/windowsagent/` —— WFP 数据面用户态

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/windowsagent/plane.go` | `WfpPlane` 实现：事务式提交、确认、回滚 | 语义必须与 `NftPlane` 一致，否则 G3 差分失败 |
| `internal/windowsagent/prepare.go` | 校验驱动可切换、快照现有 filter、准备回滚 | 快照缺失时不得进入 apply |
| `internal/windowsagent/ops.go` | 探针、事务、确认等动作的 Windows 侧实现 | 管理可达性探测是"agent 侧的一半"，仍需外部探针配合 |
| `internal/windowsagent/*_test.go` | 协议与状态机用例（不触内核） | 内核行为只能由 FI-06／FI-07 在目标机证明 |

### 3.8 `internal/management/` —— 管理面 REST API

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/management/models.go` | `Role`/`Permission`、`Agent`、`PolicyStatus` 等领域类型 | 状态迁移表 `canTransition` 决定 409 语义，改它等于改 API 契约 |
| `internal/management/store.go` | Store 侧的过滤与分页类型（`PolicyFilter`/`LogFilter`/`AuditFilter`） | 分页游标是不透明串，改编码要让旧客户端仍可用 |
| `internal/management/memstore.go` | 内存 Store 实现（策略/日志/审计/游标） | **重启即丢**，这是 FI-04 里"离线期审计缺失可接受"的前提 |
| `internal/management/server.go` | `Server` 组装、`DataPlaneProvider` 注入 | 注入点决定了测试能否用假数据面 |
| `internal/management/routes.go` | 路由表与每条路由的权限元数据 | 新增路由必须在此声明权限，否则 RBAC 测试不留痕 |
| `internal/management/middleware.go` | 请求上下文身份与公共中间件 | —— |
| `internal/management/middleware_auth.go` | 会话鉴权 + CSRF 校验（cookie 与 header 两条来源） | 跳过 CSRF 的路径等于打开跨站下发 |
| `internal/management/auth.go` | 口令哈希（PBKDF2-SHA256）、会话存储 | 降低迭代次数或换算法会破坏既有口令 |
| `internal/management/rbac.go` | 角色到权限矩阵 `Matrix`/`Can` | 矩阵是 G1 与安全审计的证据，收紧容易放容易 |
| `internal/management/ratelimit.go` | 令牌桶限流 | 限流过松等于给暴力破解开门 |
| `internal/management/login_guard.go` | 登录失败计数与锁定 | 锁定策略要可观测，否则锁死管理员 |
| `internal/management/audit.go` | 审计条目、哈希链 `sealAudit`、`VerifyChain` | 链断开是事故；改动字段顺序会全链失配 |
| `internal/management/apply.go` | 下发编排：`engineFactory`、按 Agent 加锁（`keyedMutex`） | 单飞锁缺失会导致同主机并发下发 |
| `internal/management/validate.go` | 下发前门禁 `runGates`（schema/语义/编译/矩阵）与规范化 JSON | 门禁只放行"编译与矩阵都 OK"的策略 |
| `internal/management/errors.go` | 统一错误码与响应形状 | 错误码是 API 契约，CLI 与测试都按码断言 |
| `internal/management/posture.go` | `GET /agents/{id}/posture`：健康与姿态汇总 | 它跑的是真实健康检查，别在测试里期待"总是绿" |
| `internal/management/traffic_overview.go` | 流量总览聚合接口 | 采样是累计值，聚合要带时间窗 |
| `internal/management/handlers_policy.go` | 策略 CRUD 与版本 | 版本单调性在 store 层强制，别在 handler 里绕过 |
| `internal/management/handlers_apply.go` | validate／dry-run／apply 三个端点 | apply 响应码（409/423 等）是 FI-04 的判据来源 |
| `internal/management/handlers_agents.go` | Agent 列表、统计、漂移报告 | `/drift` 是拉取式，无调度器 |
| `internal/management/handlers_auth.go` | 登录、登出、会话查询 | —— |
| `internal/management/handlers_logs.go` | 日志与审计查询（时间参数解析） | 时间窗缺省值影响证据可追溯性 |
| `internal/management/ui.go` | 内嵌看板的注册与静态资源服务 | 看板不含会话数据，故不鉴权；别往里塞敏感信息 |
| `internal/management/ui/index.html` | 看板页面骨架 | —— |
| `internal/management/ui/app.js` | 看板前端逻辑（拉取 agents/policies/流量） | —— |
| `internal/management/ui/app.css` | 看板样式 | —— |
| `internal/management/*_test.go` | 加固（`hardening_test.go`）、路由、服务端、内存 Store | `hardening_test.go` 覆盖 TLS 下限、鉴权、CSRF，改中间件必须跑它 |

### 3.9 `internal/semantic/` —— 跨平台语义契约（G3 的证据来源）

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/semantic/semantic.go` | 契约类型：用例、预期判定、分歧声明 | 契约是"两个平台必须同结论"的定义处 |
| `internal/semantic/fixture.go` | fixture 加载（含 `testdata` 内 JSON） | fixture 改了等同改契约，必须两侧同时过 |
| `internal/semantic/compare.go` | 全量对照：逐用例双目标编译并比对判定 | 必须拒绝未声明的分歧（带 tracking 才可豁免） |
| `internal/semantic/matrix.go` | 差分抽样矩阵（IPv4 五元组空间） | 抽样种子固定，随机化会破坏可复现 |
| `internal/semantic/*_test.go` | 契约、矩阵、对照、拒绝用例、fixture 错误、bench、fuzz | `TestCompareRejectedCases` 等是 G3 的直接证据 |
| `internal/semantic/testdata/` | 契约 fixture 与矩阵用例 | 只增不改语义；改语义要新用例 + 说明 |

### 3.10 `internal/traffic/` —— 计数器采样

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/traffic/traffic.go` | 解析 `/proc/net/dev` 与 nft JSON，算速率 | 本包不 shell out：命令执行只属于 `internal/linuxagent` |
| `internal/traffic/traffic_test.go` | 解析与速率用例（fixture 路径注入） | —— |

### 3.11 `internal/archtest/` —— 架构与文档红线

| 文件 | 作用 | 不读会踩的坑 |
| --- | --- | --- |
| `internal/archtest/arch_test.go` | 静态红线：只有 `platform` 能调 `ApplyPolicy`、只有 `linuxagent` 能 exec、源码不得出现 `flush ruleset`、平面包互不 import、TLS 下限、无 `replace` 指令 | 这些是"未来的人重新引入捷径"的唯一防线，不要为促成合并而放宽 |
| `internal/archtest/plan_test.go` | 守护 `docs/test-plan.md`：每条 TC 有真实测试或标 `未闭环`、FI-1…FI-6 四要素齐全、引用的测试必须存在 | 引用不存在的测试会直接失败 |
| `internal/archtest/release_test.go` | 守护 `docs/release-gates.md`（14 条 RG、状态枚举只有两种、证据路径）+ `TestNoSuppressedCIGates`（CI 不得出现 `continue-on-error`、真值短路、`set +e`） | 门禁"软化"会导致发布文档与实现脱节 |
| `internal/archtest/failure_test.go` | 守护 `docs/failure-injection.md`：8 张卡 7 列齐全、证据列指向 `evidence/`、判据禁"预期正常"、卡必须映射到 13.3 与 G2 | 删卡而散文仍提到会被抓出 |


