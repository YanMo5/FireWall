# CrossGuard 测试计划与失效注入验收

- 状态：阶段 8（管理面加固交付）适用版本
- 日期：2026-11-19（最近执行：2026-12-14）
- 关联：`AI_CONTEXT.md` 13（测试与验收）、`docs/linux-agent.md` 6（G2 清单）、
  `docs/wfp-driver.md` 8（故障注入矩阵）、`docs/policy-engine.md`（L1-L4）、
  `docs/management-api.md`（管理面契约）、`docs/adr/0002`、`docs/adr/0003`

本文是**测试方案 + 用例清单 + 证据规范**，不是功能说明。它遵守三条硬规则：

1. **"已实现"不等于"已证明"**：每条结论必须指向一条可重复执行的命令（测试名 /
   CLI 调用 / 驱动 IOCTL）和一份留存产物；只有代码没有测试的项，一律标 `未闭环`。
2. **失效注入必须留证**：注入手段、观测指标、通过判据、失败回退四要素缺一不可，
   证据按第 9 节命名留存，不允许"口头确认"。
3. **语义差异不得以"已知"放行**：`knownDivergences` 只对 fixture 里**逐条声明且带
   tracking** 的手写 packet 生效；L3 矩阵 diff 没有任何豁免（`internal/semantic/matrix.go`）。

本文自身受测试保护：`internal/archtest/plan_test.go` 会解析下面的用例表，要求每个
`TC-*` 行都有真实存在的 `Test*`/`Fuzz*`/`Benchmark*` 证据或显式 `未闭环` 标记，
并要求 `FI-1`…`FI-6` 六节齐全、四要素齐全。文档写不实，CI 直接失败。

仓库里每个文件/目录到底做什么、改一处要连带改哪些文档，见 `docs/file-map.md`
（它同样受测试保护：`TestFileMapListsExistingFiles` 要求地图列出的路径真实存在，
且 `cmd/`、`internal/` 下的每个 `.go` 都被列出）。

## 1. 测试分层与入口

| 层 | 被测对象 | 执行入口 | 能证明什么 | 不能证明什么 |
| --- | --- | --- | --- | --- |
| 单元 | 策略模型、L1/L2、地址/端口解析、编译排序 | `go test ./internal/policy/ ./internal/compiler/` | 拒绝路径、归一化、确定性 | 真实内核/驱动的行为 |
| 数据面模型 | nftables / WFP 判定模型 | `go test ./internal/backends/...` | "规则文本到判定"的语义 | 内核是否真的这样匹配 |
| 契约（G3） | 共享 fixture + 双目标编译 + 双模型判定 + 边界抽样 | `go test ./internal/semantic/` | 两侧语义一致、指纹一致 | 真实主机上的性能与失效行为 |
| Agent 集成 | 六步协议、状态机、票据、探针、回滚保留 | `go test ./internal/agent/linux/ ./internal/agent/windows/ ./internal/platform/` | 顺序不可越、失败不拆安全网 | 真实 nft/systemd/驱动 |
| 管理面集成 | HTTP、RBAC、会话、CSRF、限流、审计链、下发编排 | `go test ./internal/api/ ./cmd/serverfw/` | API 契约、越权与拒绝路径 | 真实 agent 连接与网络分区 |
| 架构红线 | 分层、TLS 下限、无 `flush ruleset`、文档与路由一致 | `go test ./internal/archtest/` | 设计约束不会静默失守 | 约束之外的新缺陷 |
| 模糊 | 策略解析、地址/端口解析、指纹解析、fixture 解析、编译管线 | `go test -fuzz=...` | 恶意输入不 panic、不静默放宽 | 语义正确性（由契约层负责） |
| 性能 | 控制面编译/预检；数据面 PPS/吞吐/时延/并发 | `go test -bench`（控制面）；实验室打流（数据面） | 容量与回归趋势 | 生产容量承诺 |
| 失效注入 | 崩溃、回滚超时、蓝屏、分区、漂移、pending 竞态 | 真实主机 / WDK 目标机（第 4 节） | fail-closed/fail-open 预设真的成立 | ——（这是唯一能证明失效行为的层） |

## 2. 执行矩阵与当前状态

> "本机"= 交付评审机（Windows，Go 工具链在 `F:\gotoolchain\go`，无 gcc）。
> CI 的等价步骤见第 6 节；CI 通过也必须附运行链接，不能只写"应该会过"。

| 编号 | 命令 | 环境 | 当前状态（2026-12-14） |
| --- | --- | --- | --- |
| E1 | `gofmt -l cmd internal` | 任意 | ✅ 无输出 |
| E2 | `go vet ./...` | 任意 | ✅ 通过 |
| E3 | `go build ./...` | linux/amd64 + windows/amd64 | ✅ 通过（本机交叉；Linux 测试二进制 15 个也构建成功） |
| E4 | `go test ./... -count=1` | 本机 + 服务器 Linux | ✅ 15 个包全部通过；服务器 `-test.shuffle=on` 15/15 通过 |
| E5 | `go test -race ./...` | 需 cgo/gcc | ❌ **本机/服务器无 race 工具链**；CI 有该步骤，但本次未附 CI 运行链接 |
| E6 | `go test -run 'TestSemanticContract|TestMatrix' ./internal/semantic/` | 任意 | ✅ 11 用例 / 53 包 / 5 拒绝用例（9 次目标检查） |
| E7 | `go test -run '^$' -fuzz '^FuzzParseAddress$' -fuzztime=8s ./internal/policy/` | 服务器 Linux | ✅ 605,320 次执行无失败 |
| E8 | `go test -run '^$' -fuzz '^FuzzCompilePolicy$' -fuzztime=8s ./internal/semantic/` | 服务器 Linux | ✅ 497,089 次执行无失败 |
| E9 | `go test -run '^$' -bench . -benchtime=200x ./internal/semantic/` | 任意 | ✅ 基线：编译双目标 16.3µs、契约 161µs、矩阵 652µs（i7-12700H） |
| E10 | `serverfw preflight -f examples/edge-web.json`（及 `linux-baseline.json`） | 任意 | ✅ 通过（CI 也作为发布门禁） |
| E11 | `go test -count=1 -v ./internal/archtest/` | 任意 | ✅ 通过（含 `TestTestPlanIsEvidenceBacked`，即本文自身的一致性检查） |
| E12 | 真实主机/驱动用例（第 4 节 FI-1…FI-6、`docs/failure-injection.md` 的 FI-01…FI-08、第 3 节 COMPAT） | Linux 主机 + WDK 目标机 | ⛔ **未执行**，见第 8 节缺口 |
| E13 | `go test -run 'TestReleaseGatesAreBlocking' ./internal/archtest/`（同批含 `TestNoSuppressedCIGates`） | 任意 | ✅ 通过（发布门禁文档自身一致 + workflow 无门禁软化；见 `docs/release-gates.md`） |
| E14 | `go test -run 'TestFailureInjectionCardsAreComplete' ./internal/archtest/` | 任意 | ✅ 通过（8 张实验卡 7 列齐全、证据列指向 `evidence/`、判据无"预期正常"、卡全部映射到 13.3 与 G2；见 `docs/failure-injection.md`） |
| E15 | 服务器只读 E2E：v5/TLS/agent/logs/metrics/nft/restore/Docker/端口/audit | 20.255.57.156 | ✅ 2026-12-14：policy v5、agent 5、TLS ok、score 13/D、audit 106、logs v5/accept、logs_dropped=0、restore checksum/nft check、8080/5432 外网超时 |
| E16 | 服务器 fuzz 其余目标 | 服务器 Linux | ✅ ParseFingerprint 901,119；ParsePort 687,061；FixtureLoad 159,960 execs 无失败 |

## 3. 测试计划表

约定：`前置` 指被测代码已构建、`go test` 可运行；所有行都在 `E4`（`go test ./...`）
之内，CI 每提交执行一次。`门禁` 列是第 7 节 G1-G4 的映射。

### 3.1 单元：策略解析、校验、冲突检测

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-POL-001 | 单元 | 管理面已启动，DB 空 | POST /policies 提交含未知字段、枚举越界、缺字段的文档 | 返回 4xx 与 `schema.*` 码；不做"忽略未知字段"的宽松解码 | `TestHTTPBadInputs`、`TestSchemaRejections`；响应体入 CI 日志 | G1 G3 |
| TC-POL-002 | 单元 | 无 | `ParseAddress` 输入裸 IP、CIDR、非掩码前缀、空白、`any` | 成功值必为掩码 IPv4；`10.0.0.5` 等价 `10.0.0.5/32`；归一化是固定点 | `TestParseAddressNormalises`、`TestParseAddressRejections`、`FuzzParseAddress` | G3 |
| TC-POL-003 | 单元 | 无 | `ParseAddress` 输入 `2001:db8::/32`、IPv4-mapped 地址 | 返回地址族错误；编译返回 `schema.unsupported_address_family`；fixture `ipv6-unsupported` 必须被两级拒绝 | `TestParseAddressRejectsIPv6AsFamilyError`、`TestSemanticContract` | G3 |
| TC-POL-004 | 单元 | 无 | `ParsePort` 输入 `0`、`65535`、`65536`、`8080-8000`、`22-`、`0x16` | 0/65535 合法；越界、反向、非十进制拒绝；fixture `port-space-endpoints` 与 `port-above-uint16` 两侧一致 | `TestParsePort`、`TestParsePortRejections`、`FuzzParsePort` | G3 |
| TC-POL-005 | 单元 | 无 | 同优先级、重叠、动作相反的两条规则（22/allow 与 22/deny，priority 均为 100） | `semantics.priority_conflict`，HTTP 409；fixture `equal-priority-conflict` 两侧编译均失败 | `TestL2RejectsEqualPriorityConflict`、`TestSemanticContract` | G1 G3 |
| TC-POL-006 | 单元 | 无 | 先宽后窄（宽规则 deny）与先宽后窄（宽规则 allow）两组 | deny 覆盖窄规则时不报错；allow 覆盖窄规则报 `semantics.redundant_rule`/`unreachable_rule` | `TestL2RejectsContractualDivergences`、`TestL2NarrowFirstBroadSecondIsFine` | G3 |
| TC-POL-007 | 单元 | 无 | 打乱输入声明顺序，多次编译同一策略 | 规则顺序只由优先级与声明顺序决定；两目标同序；字节级确定性 | `TestCompileIsDeterministic`、`TestCompileOrdersRulesByPriority`、`TestSortedRulesUsesPriorityThenDeclarationOrder` | G3 |
| TC-POL-008 | 单元 | 无 | 含 `process` 的规则编译 linux；含 `user` 的规则编译双目标 | linux 以 `semantics.platform_unsupported` 拒绝 process；两侧都拒绝 user；绝不丢弃选择器后放行 | `TestLinuxRejectsProcessRules`、`TestUserRulesAreRefusedByBothTargets`、`TestSemanticContract` | G1 G3 |
| TC-POL-009 | 单元 | 仓库内 schema 与示例齐全 | 读取 `schemas/firewall-v1.schema.json` 与 Go 常量/示例逐项比对 | 枚举、必填字段、端口正则、示例 JSON/YAML 规则 id 完全一致 | `TestSchemaMatchesTheGoModel`、`TestSchemaDeclaresEveryRequiredRuleField`、`TestExamplesStayInSync` | G3 |
| TC-POL-010 | 单元 | 无 | 编译一份策略，JSON 序列化再反序列化 | 产物带 `semanticFingerprint=sha256:...` 与 `sourceChecksum`；往返后字段不丢失 | `TestCompiledPolicyCarriesProvenance`、`TestCompiledPolicyJSONRoundTrip` | G1 G3 |

### 3.2 集成：双平台下发、状态检测、日志

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-INT-001 | 集成 | Linux fake runner | 走完 PrepareSafeApply → ApplyPolicy → Probe → ConfirmApply，并尝试越序调用 | 命令序列固定为 check、list、list table、check(rollback)、systemd-run、is-active、(load 前复核)、load、stop、reset-failed、is-active；越序被状态机拒绝 | `TestSafeApplyCommandOrder`、`TestSessionStateMachineRefusesIllegalEdges`；`NftPlane.Steps()` 入日志 | G1 G2 |
| TC-INT-002 | 集成 | Windows fake driver client | 走完同一协议并检查事务边界 | 顺序为 Status、SnapshotFilters、ArmWatchdog、BeginTransaction、InstallFilters、CommitTransaction、探针、DisarmWatchdog；失败时 AbortTransaction | `TestSafeApplyProtocolOrder`、`TestInstallFailureAbortsTransactionAndKeepsWatchdog` | G1 G2 |
| TC-INT-003 | 集成 | 两侧 plane 均可注入探针失败 | 让 agent 探针或外部探针失败/超时 | 返回 `ErrProbeFailed`；timer/watchdog 保持武装；会话停在 aborted 而不是 confirmed | `TestProbeFailureAbortsAndKeepsRollbackArmed`、`TestProbeFailureKeepsWatchdogArmed`、`TestApplyAbortsWhenExternalProbeFails` | G1 G2 |
| TC-INT-004 | 集成 | 已 Prepare 未 Probe | 直接调用 ConfirmApply；以及用未知 ticket 调用 | 拒绝并返回 `linuxagent.confirm_before_probe` / 未知票据错误；timer 未被拆除 | `TestConfirmBeforeProbeIsRefused`、`TestConfirmRejectsUnknownTicket`、`TestConfirmAfterFailedProbeKeepsTimerArmed` | G1 |
| TC-INT-005 | 集成 | 已拿到合法 ticket | 重放同一 ticket 再 apply；手工构造 ticket 直接调 ApplyPolicy | 第二次使用被 `ErrTicketAlreadyUsed` 拒绝；伪造票据被 `ErrApplyWithoutArm` 拒绝且零命令执行 | `TestApplyTicketIsNotReplayable`、`TestApplyPolicyRefusesHandBuiltTicket`、`TestRequireArmedTicketRejectsHandBuiltTicket` | G1 |
| TC-INT-006 | 集成 | 管理面 + 两个在线 agent | POST /policies/{id}/apply（多 agent），并在中途让一个 agent 失败 | 全成功时版本推进；任一失败按 autoRollback 设置整体回滚或返回 partial，且不回写"已收敛" | `TestHTTPApplySucceeds`、`TestHTTPApplyMidFleetAbortRollsBack`、`TestHTTPApplyPartialWhenAutoRollbackDisabled` | G1 G2 |
| TC-INT-007 | 集成 | 一个 offline agent、一个旧版本 agent | apply 到 offline agent；用过期 `version` 提交 apply | 离线 agent 整体拒绝（不做半下发）；版本不匹配 409；审计记录拒绝原因 | `TestHTTPApplyRefusesOfflineAgent`、`TestHTTPApplyStaleVersion` | G1 |
| TC-INT-008 | 集成 | fake runner 提供 live listing | 修改 live 规则集指纹、删除表、保留孤儿 timer | `CheckDrift` 报 drift；健康检查标记 armed but no session；未确认策略不得报告 drift OK | `TestDriftHealthStatsAndRollback`、`TestCheckDriftReadsTheKernelPersistedMarker`、`TestHealthCheckFlagsOrphanArmedTimer`、`TestDriftRequiresConfirmedPolicy` | G2 |
| TC-INT-009 | 集成 | 日志通道缓冲已满 | 连续 Emit 超过缓冲容量 | 不阻塞调用方（丢弃或计数），协议步骤不受日志影响 | `TestLogStreamNeverBlocks` | G2 |
| TC-INT-010 | 集成 | 已有审计记录 | 直接改库/改行内容后校验链；并发写入 | 链校验失败并报出首个断点；并发 append 不破坏链 | `TestVerifyChainDetectsTampering`、`TestHTTPAuditTamperDetected`、`TestMemoryStoreAuditChainIsConcurrencySafe` | G1 G2 |


### 3.3 模糊：解析器与编译管线

Fuzz 目标同时是普通单元测试（种子语料每次 `go test` 都重放），CI 另有有界变异阶段（第 6 节）。

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-FUZ-001 | 模糊 | 无 | 对 `ParseAddress` 输入任意字节串 | 不 panic；成功值必为掩码 IPv4；归一化固定点 | `FuzzParseAddress`；`-fuzztime` 运行日志（本机 343,491 execs） | G3 |
| TC-FUZ-002 | 模糊 | 无 | 对 `ParsePort` 输入任意字节串 | 不 panic；any 覆盖全端口空间；拒绝 0-65535 之外与反向区间 | `FuzzParsePort` | G3 |
| TC-FUZ-003 | 模糊 | 无 | 对 `ParseFingerprint` 输入任意 nft listing 文本 | 不 panic；成功值不含分隔符、确实来自 marker；由值重建的 live 形态可再次解析 | `FuzzParseFingerprint` | G2 |
| TC-FUZ-004 | 模糊 | 无 | 对 `semantic.Load` 输入任意 JSON（含真实 fixture 种子） | 不 panic；接受的文档必有用例 id 且唯一 | `FuzzFixtureLoad` | G3 |
| TC-FUZ-005 | 模糊 | 无 | 任意 JSON 文档 → L1/L2 → 双目标编译 → Linux 渲染 | 通过 L1/L2 后的拒绝必须是 `policy.Violations`；双目标指纹一致；渲染永不含 `flush ruleset` 且必带漂移标记 | `FuzzCompilePolicy`；本机 460,288 execs 无失败 | G1 G3 |

### 3.4 性能

控制面可由 CI 执行；数据面指标必须在实验室按固定内核/驱动版本采集，否则不可比。

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-PERF-001 | 性能 | 固定内核与 nft 版本，规则数 100/1k/10k 三档，`tcpreplay`/`pktgen` 打流 | 逐档测量 PPS 与吞吐，重复 3 轮取中位数 | 给出每档 PPS、Gbps、丢包率与 CPU 占用；与上一版本对比劣化不超过 10% 才允许发布 | 未闭环（无打流 harness）：结果表 + `sar`/`mpstat` 采样 → `evidence/perf/` | G2 |
| TC-PERF-002 | 性能 | 同上，`nf_conntrack` 可用 | 用 `conntrack -S` 的 `insert_failed`/`new` 与 `/proc/net/netfilter/nf_conntrack_count` 采样并发与新建速率 | 记录最大并发连接与新建连接率，达到表上限时明确失败模式（丢弃而非放过） | 未闭环（无打流 harness）：`conntrack -S` 快照、曲线图 | G2 |
| TC-PERF-003 | 性能 | 同上 | 测量新建连接时延与已建立流时延，报告 p50/p99/p999 | 给出分布而不是均值；p99 超过预算必须标注并给出容量上限 | 未闭环（无打流 harness）：时延直方图 + 原始 csv | G2 |
| TC-PERF-004 | 性能 | Go 工具链 | `go test -run '^$' -bench . -benchtime=200x ./internal/semantic/` | 控制面基线不劣化：编译双目标 16.3µs、契约 161µs、矩阵 652µs（i7-12700H 基线，跨机比较只用同机趋势） | `BenchmarkCompileBothTargets`、`BenchmarkContractCompare`、`BenchmarkMatrix` 输出 | G3 |

> 说明：TC-PERF-001…003 的 harness **尚未建立**（仓库无打流脚本），因此这三项按
> "未闭环"处理，不能被当作"性能已达标"。TC-PERF-004 已可执行并有基线数字。

### 3.5 安全

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-SEC-001 | 安全 | 三个角色账号 | 遍历路由表，对每个端点用每个角色请求 | 无权限返回 403；矩阵与文档一致；每个路由都有文档行 | `TestHTTPAuthorizationMatrix`、`TestRBACMatrixMatchesDocumentation`、`TestEveryRouteIsDocumented` | G1 |
| TC-SEC-002 | 安全 | 已登录会话 | 过期、登出后重用、伪造 cookie | 拒绝并清除 cookie；绝对 TTL 生效 | `TestHTTPAuthSessionLifecycle` | G1 |
| TC-SEC-003 | 安全 | cookie 模式 | 跨站表单 POST（无 CSRF 头） | 拒绝 403；bearer 模式不受影响 | `TestHTTPCookieModeCSRF` | G1 |
| TC-SEC-004 | 安全 | 已登录 | 突发请求超过限流（0.2/s burst 5 与 20/s burst 40 两档） | 429 并带 `Retry-After`；不影响其他主体的配额 | `TestHTTPRateLimited` | G1 |
| TC-SEC-005 | 安全 | 无 | 检查所有 `tls.Config` 字面量与 ServeTLS 路径 | 最低版本 TLS 1.3；无任何降级分支；负向测试证明检查器能抓到 TLS 1.2 | `TestTLSConfigPinsTheFloor`、`TestTLSConfigNeverLowersTheFloor`、`TestTLSFloorCheckerCatchesALoweredConfig` | G1 |
| TC-SEC-006 | 安全 | 无 | `-insecure-http` 绑定 `:8443`、`0.0.0.0`、`[::]`、`127.0.0.1` | 空 host 与通配地址一律拒绝（fail-closed）；只有回环地址允许明文 | `TestIsLoopback`、`TestRunServeRefusesUnsafeConfiguration` | G1 |
| TC-SEC-007 | 安全 | 无 | 用含引号/换行/分号的 rule id、地址、日志前缀构造策略并渲染 | 渲染器拒绝不安全输入；全仓库源码不出现 `flush ruleset` | `TestRenderRefusesUnsafeInput`、`TestNoFlushRulesetInSource`、`TestRenderNeverFlushesWholeRuleset` | G1 G3 |
| TC-SEC-008 | 安全 | 无 | `-probe-url` 用 `http://` 指向非回环、空 host、非法 scheme | 启动即拒绝；未配置探针时所有 apply 被拒（不能"无探针也下发"） | `TestParseProbeURL`、`TestUnconfiguredProbeAlwaysFails`、`TestHTTPProbeClassifiesTheResponse` | G1 |
| TC-SEC-009 | 安全 | 无 | 静态扫描分层与调用点 | 管理面不 import 具体 agent；只有 Engine 调用 ApplyPolicy；无 shell 越界；两 agent 互不 import | `TestManagementPlaneNeverNamesAnAgent`、`TestApplyPolicyIsCalledOnlyByTheEngine`、`TestNoShellOutsOutsideTheLinuxAgent`、`TestPlanePackagesDoNotImportEachOther` | G1 |
| TC-SEC-010 | 安全 | 发布流水线 | 检查 SBOM、cosign 签名、来源证明、安装包签名、依赖锁定与漏洞扫描 | 五项齐全且可验证 | 未闭环 | G4 |

### 3.6 兼容

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-COMPAT-001 | 兼容 | 6 台 VM：Ubuntu 22.04/24.04、Debian 12、RHEL 9，内核 5.15/6.1/6.8，nft 0.9.8/1.0.x | 每台跑 preflight、dry-run、完整 apply、回滚超时、重启接管 | 全部通过或给出明确版本门槛；任何"仅此发行版失败"必须记录并阻断 | 未闭环 | G2 |
| TC-COMPAT-002 | 兼容 | Win10 1809/22H2、Win11 23H2、Server 2019/2022 | 驱动加载/卸载 1000 次、apply/rollback、蓝屏恢复 | 与 INF 声明范围一致；无 22.9 类 cat 错误 | 未闭环 | G2 |
| TC-COMPAT-003 | 兼容 | 容器（无 CAP_NET_ADMIN、无 systemd） | 尝试 apply | 明确拒绝（`ErrRollbackNotArmed`），不静默降级为"无回滚下发" | 未闭环 | G2 |

### 3.7 语义契约（G3）

| 用例ID | 类型 | 前置 | 步骤 | 期望 | 证据留存方式 | 门禁 |
| --- | --- | --- | --- | --- | --- | --- |
| TC-SEM-001 | 契约 | fixture 已加载 | 对每个 case 编译双目标、用两个独立模型判定每个 packet | 判定与期望一致；无未解释分歧；指纹一致 | `TestSemanticContract`；报告 JSON（cases/packets/rejectedChecked） | G3 |
| TC-SEM-002 | 契约 | 同上 | 按策略自身边界生成抽样点并比对 | 零 diff；覆盖类别齐全且确定性可复现 | `TestMatrixHasNoUnexplainedDiff`、`TestMatrixCoversTheMandatedCategories`、`TestMatrixIsDeterministic` | G3 |
| TC-SEM-003 | 契约 | 人为制造一侧模型漂移 | 运行矩阵 | 必须报告 diff（负向对照，证明门禁不是恒真） | `TestMatrixCatchesAPlatformDrift` | G3 |
| TC-SEM-004 | 契约 | 无 | 同一策略编译两目标；交换规则优先级 | 指纹平台中立；顺序改变必然改变指纹 | `TestFingerprintIsPlatformNeutral`、`TestFingerprintIsOrderSensitive` | G3 |
| TC-SEM-005 | 契约 | 无 | 运行 `rejectedCases`；给未声明分歧 | 只接受带 tracking 的声明分歧；拒绝用例必须带期望码失败 | `TestCompareRejectedCases`、`TestCompareAcceptsOnlyDeclaredDivergences` | G3 |
| TC-SEM-006 | 契约 | 第 5 节新增 5 个边界用例 | 运行契约与矩阵 | 4 个有效用例零 diff、1 个拒绝用例两侧拒绝 | `TestSemanticContract`（fixture 内 `direction-both-expansion`、`src-and-dst-conjunctive`、`host-prefix-precedence`、`port-space-endpoints`、`port-above-uint16`） | G3 |


## 4. 失效注入用例（AI_CONTEXT.md 验收清单 1-6）

每一项都必须留存四要素：**注入手段 / 观测指标 / 通过判据 / 失败回退**。用户态可自动化的
部分已写成测试；只有真实主机/驱动能证明的部分明确标 `未闭环`，并给出实验室步骤。

可执行的实验卡（7 列：编号/故障/手段/指标/判据/证据/门禁映射，含 `verdict.json` 与时间线格式）
在 `docs/failure-injection.md`。两处编号对应：本节 `FI-1…FI-6` ↔ 卡 `FI-01…FI-06`；
卡集额外含 `FI-02`（进程僵死）、`FI-08`（重启持久化，预设 fail-open，发布阻断缺口），
本节不再重复。**判据冲突时以卡集为准**（卡集带证据目录与执行纪律，且受
`TestFailureInjectionCardsAreComplete` 保护）。

### FI-1 Linux Agent 进程崩溃：规则集是否继续生效、是否被清空

- **注入手段**：在已确认策略的主机上 `systemctl kill -s SIGKILL serverfw`
  （或 `kill -9` 直接杀进程），再在 apply 过程中（timer 已武装、candidate 已加载）
  重复一次。整机崩溃/重启是**另一张卡**（`docs/failure-injection.md` FI-08），其预设是
  fail-open，不得并入本卡结论。
- **观测指标**：
  1. `nft list ruleset` 与 `nft list table inet cg` 的前后快照（含规则条数、指纹）；
  2. `ParseFingerprint` 从 live listing 提取的指纹是否等于最后一次确认版本；
  3. 未放行端口的连接探测（应被拒）与已放行端口的连接探测（应通）；
  4. 重启后 `HealthCheck` 输出与 `systemctl is-active nft-rollback.timer`；
  5. journald 中是否出现 `flush ruleset` 或空规则集告警。
- **通过判据**：nftables 规则由内核持有，**进程级**崩溃后规则集必须**保持**（fail-closed），
  指纹不变、规则数等于最后确认版本、未放行流量仍被拒；崩溃不得产生空规则集；
  timer 若仍在武装，重启后的 Agent 必须以 `armed but no session is tracked`（`stale_timer`）
  暴露，而不是静默接管或覆盖（docs/linux-agent.md 5、11.3）。本判据只对进程崩溃成立：
  整机重启后规则集与 transient timer 均不存在（FI-08），不得用本卡结论外推 fail-closed。
- **失败回退**：一旦观测到规则集为空或放行变宽，立即判定 G2 失败并阻断发布；现场先
  `systemctl stop nft-rollback.timer` 防止二次触发，再 `nft -f /var/lib/crossguard/rollback.nft`
  恢复（该文件是作用域原子恢复、步骤 2b 已用 `nft --check` 证明可加载）。
  `snapshot.ruleset.nft` 是 `nft list ruleset` 的审计副本，**不能**直接再用 `nft -f` 加载
  （已存在的表会报 File exists），只能作为人工重建的依据；若 rollback 文件也不可用，
  必须从管理面重新下发最后确认版本，不允许以 `flush ruleset` 或空规则集收场。
- **现有证据**：检测路径有自动化测试 `TestHealthCheckFlagsOrphanArmedTimer`、
  `TestStaleTimerIsDiagnosedNotOverwritten`；**崩溃存活本身未闭环**（需真实主机）。
- **门禁**：G2。

### FI-2 Linux 定时回滚超时：候选规则集导致管理不可达时是否按时恢复

- **注入手段**：构造一份拒绝管理端口（如 443/tcp 入向）的候选策略，apply 后让外部探针
  失败；备选可在独立 `table inet cgtest` 内丢包并由同一 harness 在观测后
  `nft delete table inet cgtest` 清理。**不得**用 `iptables -I INPUT -p tcp --dport 443 -j DROP`
  模拟链路中断：`rollback.nft` 只做 `destroy table inet cg` 重建，不覆盖 `filter` 表，
  回滚后通道依然不通，会导致"回滚失败"的误判。观察
  `--on-active=5min` 的 `nft-rollback.timer` 到点行为。
- **观测指标**：`systemctl list-timers nft-rollback.timer`；`journalctl -u nft-rollback.service`；
  live 指纹与规则数（到点前后各一次）；管理通道连通性探测结果；审计中的
  `PrepareSafeApply`/`Probe`/`AbortApply` 阶段与时间戳。
- **通过判据**：`Probe` 失败后**不得**出现 `systemctl stop nft-rollback.timer`；
  到点后 live 指纹必须回退为 apply 前的指纹，管理通道恢复；`rollback.nft` 必须能一次
  加载成功（步骤 2b 已用 `nft --check` 证明）；整个过程不得出现 `flush ruleset`。
- **失败回退**：手动执行 runbook（`nft -f rollback.nft`、`systemctl stop nft-rollback.timer`），
  若仍不可达则通过带外控制台恢复并升级事件；该用例失败即 G1 失败（"回滚已武装"不成立）。
- **现有证据**：`TestProbeFailureAbortsAndKeepsRollbackArmed`、
  `TestConfirmAfterFailedProbeKeepsTimerArmed`、`TestRollbackScriptIsScopedAtomicRestore`、
  `TestPrepareRefusesUnloadableRollback` 已证明"武装/不拆/可加载"；
  **到点自动恢复的真实计时未闭环**（需真实 systemd 主机）。
- **门禁**：G1、G2。

### FI-3 Windows 驱动蓝屏后：重启是否存在残留 WFP 过滤器

- **注入手段**：在 `CommitTransaction` 之后、`ConfirmApply` 之前触发受控蓝屏
  （键盘发起崩溃 Ctrl+ScrollLock 或测试用 `KeBugCheckEx` 开关），随后重启；
  变体：`sc stop cgcallout` 与整机断电。
- **观测指标**：重启前后 `netsh wfp show filters file=...` 导出的 XML 中 CrossGuard
  sublayer/filter 数；`CG_IOCTL_GET_STATUS` 的 filter/pending 计数；`sc query cgcallout`；
  `cg.drain.*` 事件；`FwpsCalloutUnregisterById0` 返回值。
- **通过判据**：驱动使用 `FWPM_SESSION_FLAG_DYNAMIC`，会话句柄随进程/驱动卸载关闭，
  因此重启后 BFE 中**不得残留**指向 CrossGuard 的 filter（数量为 0）；
  重新下发后 filter 数必须等于最后确认版本的规则数，不多不少；
  卸载路径不得出现 `cg.drain.incomplete`。
- **失败回退**：`sc stop cgcallout` 后在安全模式导出/清理残留 filter，保留
  `!analyze -v` 与 `!wdfkd.wdflogdump cgcallout`；残留即 G2 失败并阻断发布。
- **现有证据**：用户态模型 `TestRollbackRestoresAndDisarms`、`TestArmabilityAndHealth`
  只证明协议语义；**内核与重启行为未闭环**（需 WDK 目标机 + Driver Verifier）。
- **门禁**：G2。

### FI-4 管理面不可达：Agent 是否按最后已确认策略独立运行、重连是否拒绝降级

- **注入手段**：停掉管理面进程 / 切断管理网（hypervisor link down 或 nft 规则丢包），
  持续 15 分钟以上；期间重放一次"版本更旧"的 apply。
- **观测指标**：agent 日志（是否错误地 stop timer 或回滚已确认版本）；`GetStats` 的
  `policyName`/`version`/`lastReloadUtc`；live 规则集指纹；管理面重连后 `GET /agents/{id}`
  与 apply 响应码；审计链中 offline 与拒绝记录。
- **通过判据**：已确认策略必须继续生效（无 timer 武装、无回滚），业务流按策略放行/拒绝；
  重连后管理面不得用旧版本或错误指纹覆盖（`version` 单调 + `expectedVersion` 校验），
  必须返回 409 而不是"顺手对齐"；审计必须记录离线期间与拒绝原因。
- **失败回退**：若发生降级覆盖，管理面立刻 `Rollback` 到上一版本并冻结 apply 权限；
  以审计链定位越权调用者；G1、G2 同时判失败。
- **现有证据**：`TestHTTPApplyRefusesOfflineAgent`、`TestHTTPApplyStaleVersion`、
  `TestDriftRequiresConfirmedPolicy`；**真实分区下的 Agent 自治未闭环**。
- **门禁**：G1、G2。

### FI-5 nftables 规则集与编译产物 drift：是否检测指纹不匹配并告警

- **注入手段**：在已确认策略的主机上手工 `nft delete rule inet cg input handle N`，
  或 `nft flush chain inet cg input`，或改掉 `cgmeta` 里的指纹注释。
- **观测指标**：`CheckDrift` 返回值；`GET /api/v1/agents/{id}/drift` 响应；
  live listing 与期望指纹的对比；审计/日志中的 drift 事件。
- **通过判据**：指纹不匹配必须报 `ruleset drift detected`（不得返回 OK）；
  指纹只能来自 `chain cgmeta` 的规则注释（文件头注释在内核中不存在）；
  无标记的旧产物必须报 drift（升级窗口的期望行为）。
- **失败回退**：立即 `Rollback` 到已确认版本或重新下发；若 drift 由攻击造成，
  按安全事件处理并保全 `nft list ruleset` 证据。
- **现有证据**：`TestCheckDriftReadsTheKernelPersistedMarker`、
  `TestFingerprintMarkerIsPersistedAsRuleComment`、`FuzzParseFingerprint`；
  **周期巡检未闭环**：仓库没有调度器，`GET /drift` 目前是拉取式，所以"自动发现并告警"
  只能靠外部巡检系统补齐（docs/linux-agent.md 11.1）。在补齐前该条不得标"已满足"。
- **门禁**：G2。

### FI-6 WFP ALE 层 pending 被第三方终结：flowDeleteFn 后是否阻止 FwpsCompleteOperation0

- **注入手段**：`CG_FAULT_INJECT` 构建 + `CG_IOCTL_TEST_ABORT_FLOW` 主动拆 flow；
  `CgFaultCompleteDelayUs=200000` 打开"判定已定、尚未完成"窗口；
  `CgFaultDeleteDelayUs=0` 复现持锁拆除（详见 docs/wfp-driver.md 8.1 F1-F3），
  F3 循环 10k 次。
- **观测指标**：`CG_STATUS_REPLY` 的 `Completed`/`Suppressed`/`Pending`/`Timeouts`/
  `OverflowDrops`/`AssociateFailures` 前后快照；ETW `cg.pend.*` 序列；Driver Verifier 的
  Special Pool + Pool Tracking 报告；`!analyze -v`（失败时）。
- **通过判据**：`Completed + Suppressed == 总 pend 数`；被抑制 flow 在 ETW 中**没有**
  `cg.pend.completed`；`FwpsCompleteOperation0` 只能从 `CgCompletePending` 单一出口调用；
  10k 次竞态循环无死锁、无 use-after-free、无 bugcheck；超时用例 `Timeouts +1` 且连接
  被判 BLOCK（fail-closed）。
- **失败回退**：立即 `sc stop cgcallout` 停用数据面并回退到上一签名版本；保留 ETL 与
  dump；G2 阻断发布。
- **现有证据**：用户态协议测试 `TestProbeFailureKeepsWatchdogArmed` 只覆盖 agent 侧；
  **内核侧 F1-F7 未闭环**（需 WDK 编译 + Driver Verifier + 目标机）。
- **门禁**：G2。

### 4.1 失效注入证据目录

```
evidence/FI-<n>/<UTC timestamp>/
  meta.json            # commit sha、主机名、OS/内核/nft/驱动版本、操作者、起止时间
  before/              # nft list ruleset、netsh wfp show filters、GET_STATUS、指纹
  after/               # 同上（注入后 / 恢复后）
  timeline.log         # journald 或 ETW 转 JSON 的关键事件序列
  verdict.json         # 通过判据逐条结论 + 原始计数 + 证据文件 sha256
```


## 5. 语义契约 fixture 的 5 个边界用例

这 5 个用例已加入 `internal/semantic/testdata/semantic_contract.json` 并被
`TestSemanticContract` 与矩阵测试证明（当前 fixture：11 cases、53 packets、
5 rejectedCases、9 次目标检查）。新增用例只允许"两侧判定一致且与期望一致"，
不接受 `knownDivergences` 放行。

**5.1 `direction-both-expansion`：方向展开与方向隔离**

```json
{
  "id": "direction-both-expansion",
  "policy": {
    "apiVersion": "firewall/v1", "kind": "Policy",
    "metadata": { "name": "both-directions", "version": 1 },
    "spec": {
      "defaultAction": "deny",
      "rules": [
        { "id": "allow-https-both", "priority": 100, "direction": "both", "action": "allow", "protocol": "tcp", "source": "any", "destination": "any", "port": "443", "log": false },
        { "id": "deny-admin-inbound", "priority": 110, "direction": "inbound", "action": "deny", "protocol": "tcp", "source": "any", "destination": "any", "port": "8443", "log": false }
      ]
    }
  },
  "packets": [
    { "id": "https-outbound", "direction": "outbound", "protocol": "tcp", "src": "192.0.2.5", "dst": "198.51.100.10", "dport": 443, "state": "new", "expect": { "action": "allow", "ruleId": "allow-https-both" } },
    { "id": "admin-outbound-not-denied", "direction": "outbound", "protocol": "tcp", "src": "192.0.2.5", "dst": "198.51.100.10", "dport": 8443, "state": "new", "expect": { "action": "deny", "ruleId": "" } }
  ]
}
```

`both` 必须同时覆盖两个方向；只声明 inbound 的 deny 不得外溢到 outbound
（否则 nft 的 input/output 链与 WFP 的连接方向层会分叉）。

**5.2 `src-and-dst-conjunctive`：源与目的是 AND 而不是 OR**

```json
{
  "id": "src-and-dst-conjunctive",
  "policy": {
    "apiVersion": "firewall/v1", "kind": "Policy",
    "metadata": { "name": "src-and-dst", "version": 3 },
    "spec": {
      "defaultAction": "deny",
      "rules": [
        { "id": "allow-db-from-app", "priority": 100, "direction": "inbound", "action": "allow", "protocol": "tcp", "source": "10.0.0.0/8", "destination": "192.0.2.0/24", "port": "3306", "log": false },
        { "id": "deny-db-anywhere", "priority": 110, "direction": "inbound", "action": "deny", "protocol": "tcp", "source": "any", "destination": "any", "port": "3306", "log": false }
      ]
    }
  },
  "packets": [
    { "id": "app-to-db", "direction": "inbound", "protocol": "tcp", "src": "10.1.2.3", "dst": "192.0.2.9", "dport": 3306, "state": "new", "expect": { "action": "allow", "ruleId": "allow-db-from-app" } },
    { "id": "app-to-wrong-dst", "direction": "inbound", "protocol": "tcp", "src": "10.1.2.3", "dst": "198.51.100.9", "dport": 3306, "state": "new", "expect": { "action": "deny", "ruleId": "deny-db-anywhere" } },
    { "id": "wrong-src-to-db", "direction": "inbound", "protocol": "tcp", "src": "203.0.113.5", "dst": "192.0.2.9", "dport": 3306, "state": "new", "expect": { "action": "deny", "ruleId": "deny-db-anywhere" } }
  ]
}
```


**5.3 `host-prefix-precedence`：/32 例外只能覆盖一个地址**

```json
{
  "id": "host-prefix-precedence",
  "policy": {
    "apiVersion": "firewall/v1", "kind": "Policy",
    "metadata": { "name": "host-prefix", "version": 1 },
    "spec": {
      "defaultAction": "deny",
      "rules": [
        { "id": "allow-admin-host", "priority": 100, "direction": "inbound", "action": "allow", "protocol": "tcp", "source": "203.0.113.7/32", "destination": "any", "port": "22", "log": true },
        { "id": "deny-ssh-subnet", "priority": 110, "direction": "inbound", "action": "deny", "protocol": "tcp", "source": "203.0.113.0/24", "destination": "any", "port": "22", "log": false }
      ]
    }
  },
  "packets": [
    { "id": "admin-host", "direction": "inbound", "protocol": "tcp", "src": "203.0.113.7", "dst": "192.0.2.5", "dport": 22, "state": "new", "expect": { "action": "allow", "ruleId": "allow-admin-host" } },
    { "id": "lower-neighbour", "direction": "inbound", "protocol": "tcp", "src": "203.0.113.6", "dst": "192.0.2.5", "dport": 22, "state": "new", "expect": { "action": "deny", "ruleId": "deny-ssh-subnet" } },
    { "id": "upper-neighbour", "direction": "inbound", "protocol": "tcp", "src": "203.0.113.8", "dst": "192.0.2.5", "dport": 22, "state": "new", "expect": { "action": "deny", "ruleId": "deny-ssh-subnet" } },
    { "id": "outside-subnet", "direction": "inbound", "protocol": "tcp", "src": "203.0.114.7", "dst": "192.0.2.5", "dport": 22, "state": "new", "expect": { "action": "deny", "ruleId": "" } }
  ]
}
```

**5.4 `port-space-endpoints`：uint16 端口空间的两端**

```json
{
  "id": "port-space-endpoints",
  "policy": {
    "apiVersion": "firewall/v1", "kind": "Policy",
    "metadata": { "name": "port-edges", "version": 1 },
    "spec": {
      "defaultAction": "deny",
      "rules": [
        { "id": "allow-port-zero", "priority": 100, "direction": "inbound", "action": "allow", "protocol": "tcp", "source": "any", "destination": "any", "port": "0", "log": false },
        { "id": "allow-port-max", "priority": 110, "direction": "inbound", "action": "allow", "protocol": "tcp", "source": "any", "destination": "any", "port": "65535", "log": false }
      ]
    }
  },
  "packets": [
    { "id": "port-zero", "direction": "inbound", "protocol": "tcp", "src": "198.51.100.10", "dst": "192.0.2.5", "dport": 0, "state": "new", "expect": { "action": "allow", "ruleId": "allow-port-zero" } },
    { "id": "port-max", "direction": "inbound", "protocol": "tcp", "src": "198.51.100.10", "dst": "192.0.2.5", "dport": 65535, "state": "new", "expect": { "action": "allow", "ruleId": "allow-port-max" } },
    { "id": "port-max-minus-one", "direction": "inbound", "protocol": "tcp", "src": "198.51.100.10", "dst": "192.0.2.5", "dport": 65534, "state": "new", "expect": { "action": "deny", "ruleId": "" } },
    { "id": "port-zero-udp", "direction": "inbound", "protocol": "udp", "src": "198.51.100.10", "dst": "192.0.2.5", "dport": 0, "state": "new", "expect": { "action": "deny", "ruleId": "" } }
  ]
}
```

**5.5 `port-above-uint16`（拒绝用例）：65536 必须被 L1 拒绝**

```json
{
  "id": "port-above-uint16",
  "target": "both",
  "policy": {
    "apiVersion": "firewall/v1", "kind": "Policy",
    "metadata": { "name": "port-overflow", "version": 1 },
    "spec": {
      "defaultAction": "deny",
      "rules": [
        { "id": "allow-bad-port", "priority": 100, "direction": "inbound", "action": "allow", "protocol": "tcp", "source": "any", "destination": "any", "port": "65536" }
      ]
    }
  },
  "expectCodes": ["schema.invalid_port"]
}
```

如果某个目标"接受"了 65536 并截断成 0，实际下发的就是 `tcp dport 0`——一条与作者
意图无关的放行规则。必须在 L1 拒绝，而不是在编译器里做任何取模。


## 6. CI 流水线阶段与阻断规则

现有 `.github/workflows/ci.yml` 已实现 P0-P9（P7 模糊阶段本次接入，P5 依赖 ubuntu
自带 gcc）；P10-P13 是发布前必须补齐的阶段，未接入前对应制品**不得发布**。

| 阶段 | 名称 | 命令 / 动作 | 阻断 | 失败含义 |
| --- | --- | --- | --- | --- |
| P0 | 文档一致性 | `go test -count=1 -v ./internal/archtest/` | 是 | 红线、TLS 下限、路由/RBAC 文档、**本测试计划**与实际测试不一致 |
| P1 | 格式 | `gofmt -l cmd internal` 必须为空 | 是 | 存在未格式化代码 |
| P2 | 静态检查 | `go vet ./...` | 是 | 可疑代码 |
| P3 | 双目标构建 | `go build ./...` + `GOOS=windows GOARCH=amd64 go build ./...` | 是 | 任一平台不可构建 |
| P4 | 单元 + 集成 + 契约 + 模糊种子 | `go test ./...` | 是 | 任一用例失败（含 fixture 瘦身保护） |
| P5 | 竞态 | `go test -race ./...`（ubuntu，自带 gcc） | 是 | 数据竞争；本次交付的本机未证，以链接为准 |
| P6 | 覆盖率 | 每个逻辑包 ≥70% | 是 | 覆盖回退 |
| P7 | 模糊时长 | `go test -run '^$' -fuzz '^FuzzParseAddress$' -fuzztime=20s ./internal/policy/`，Port / Fingerprint / FixtureLoad / CompilePolicy 同式 | 是 | 解析器或编译管线在恶意输入下崩溃 |
| P8 | L3 差分 + 发布门禁 | `go test -run Matrix ./internal/semantic/`；`serverfw preflight -f examples/*.json` | 是 | 语义漂移或示例不可发布；**矩阵 diff 无豁免** |
| P9 | Windows 原生 | `windows-latest`：`go build`、`go vet`、`go test ./...` | 是 | Windows agent 只能在 Linux runner"编译通过"不算证明 |
| P10 | 控制面性能基线 | `go test -run '^$' -bench . -benchtime=200x ./internal/semantic/`，结果附 artifact | 警告 | 趋势劣化 >20% 需评审（暂不阻断，先积累 10 个基线点） |
| P11 | 数据面性能（实验室） | 第 3.4 节 TC-PERF-001…003 | 发布阻断 | 无数据即视为未验证 |
| P12 | 驱动验证（实验室） | WDK 编译 + Driver Verifier 24h + `docs/wfp-driver.md` 8.1 F1-F7 | 发布阻断 | 内核失效行为未证明 |
| P13 | 供应链（G4） | SBOM、cosign 签名、来源证明、MSI/INF 签名、依赖锁定与漏洞扫描 | 发布阻断（**当前缺失**） | 制品不可信 |

阻断规则（无例外）：

1. 任何阶段失败 → 该提交不得合并；不允许"用例不稳定先跳过"——不稳定用例必须修复或
   删除并把覆盖缺口写进第 8 节。
2. 语义差异不得以 `knownDivergences` 放行矩阵 diff；`knownDivergences` 条目必须带
   tracking 编号，缺失即 fixture 加载失败。
3. 拒绝用例必须"编译失败且带期望码"；"编译成功但警告"不算拒绝。
4. 文档与代码不一致（路由、RBAC、测试计划）由 P0 判失败，而不是 code review 兜底。

## 7. G1-G4 门禁证据现状

| 门禁 | 已由自动化证明 | 仅有模型/文档 | 未闭环（阻断项） | 结论 |
| --- | --- | --- | --- | --- |
| G1 安全下发 | 六步顺序、状态机越序拒绝、探针失败保留回滚、票据单次、Confirm 早于 Probe 拒绝、管理面下发编排、TLS/CSRF/RBAC | 回滚 runbook | FI-2 真实计时、管理面分区（FI-4 实机） | **代码层成立，实机未证** |
| G2 失效可预期 | 用户态全部拒绝路径、漂移检测（拉取式）、孤儿 timer 诊断、Windows watchdog 协议 | 驱动 rundown 设计（ADR-0002） | `docs/failure-injection.md` 的 FI-01 崩溃存活、FI-02 僵死、FI-04 实机分区、FI-06 蓝屏残留、FI-07 内核竞态、FI-08 重启 fail-open、周期巡检调度、兼容矩阵（8 张卡全部未执行） | **显著缺口，不得宣称已满足** |
| G3 语义一致性 | 11 用例 / 53 包 / 5 拒绝用例两侧一致；矩阵抽样零 diff；指纹平台中立且顺序敏感；负向对照证明门禁非恒真 | —— | 仅有 IPv4 五元组；进程/用户维度按设计拒绝 | **本版成立（范围受限于 IPv4 五元组）** |
| G4 供应链基线 | 版本坐标、`release-check`、CI 依赖/漏洞扫描、SBOM/签名/SLSA 脚本与 release workflow 已接入（2026-12-09） | `docs/release-gates.md`（14 项 RG 门禁方案） | 真实 tag 的 SBOM/cosign/provenance evidence；Windows MSI/驱动 WHCP+EV 签名；P0 扫描报告 | **工程就绪，证据未闭环，禁止发布** |

## 8. 缺口清单（按阻断对象）

1. **G4 证据仍未闭环**（发布阻断）：工程侧已补 `serverfw version`、
   `release-check`、build/SBOM/sign/vuln/verify/rollback 脚本与 release workflow，
   CI 已跑依赖/漏洞扫描（见 `docs/release-gates.md` §10）；但真实 tag 的 SBOM/cosign/
   provenance evidence、Windows MSI/驱动 WHCP+EV 签名、P0 扫描报告仍不存在。当前仅
   "零第三方依赖 + 流水线就绪"是事实，它不是一份已签发的供应链证明。
2. **FI-01…FI-08 需要真实主机与 WDK 目标机**（发布阻断）：本仓库只能证明协议与诊断路径，
   不能证明崩溃存活、僵死回滚、定时恢复、蓝屏残留、内核竞态与重启持久化。实验卡见
   `docs/failure-injection.md`（7 列卡片 + `verdict.json` 结构 + 时间线格式，受
   `TestFailureInjectionCardsAreComplete` 保护）。
3. **`-race` 未在本机证明**（合并阻断）：机器无 gcc；必须附 CI 运行链接。
4. **drift 周期巡检缺失**（G2 阻断）：`/drift` 是拉取式，无调度器、无审计写入。
5. **数据面性能 harness 缺失**（发布阻断）：无 `tcpreplay`/`pktgen` 脚本，TC-PERF-001…003
   未执行。
6. **Linux/Windows 兼容矩阵未执行**（发布阻断）。
7. **驱动构建未在本机验证**（发布阻断）：`docs/wfp-driver.md` 10.1 已声明，需 WDK 机器
   编译一次并保存产物哈希。
8. **整机重启后 fail-open（新发现，G2 阻断）**：`nft -f` 不写持久化文件、`systemd-run
   --on-active` 产生的是 transient unit、Agent 不在 boot 时重建已确认策略，因此主机重启后
   既无规则集也无回滚 timer。这是设计缺口而非测试缺口；修复方向（boot 加载最后确认产物或
   由宿主机 `nftables.service` 兜底）确定前，任何"Linux 侧 fail-closed"表述都不成立。
   见 `docs/failure-injection.md` FI-08。

## 9. 证据留存规范

- 目录：`evidence/<门禁>/<用例ID>/<yyyyMMddTHHmmssZ>/`（UTC，`Z` 结尾）。
- 每次运行必须写 `meta.json`：commit sha、构建号、主机名、OS/内核、nft/systemd 版本、
  驱动版本与签名状态、操作者、命令原文、起止时间。
- 原始产物：`nft list ruleset`、`netsh wfp show filters` XML、`CG_IOCTL_GET_STATUS` JSON、
  ETL 转 JSON、审计链导出、benchmark 输出。全部记录 sha256。
- `verdict.json`：逐条通过判据的结论（pass/fail）与原始计数，不得只写"看起来正常"。
- 保留期：发布制品对应证据至少保留到该版本 EOL；失效注入证据永久保留。
- CI 产物：覆盖率、契约报告、benchmark、fuzz 日志作为 workflow artifact 上传，链接写进
  发布说明。

