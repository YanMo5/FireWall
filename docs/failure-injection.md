# CrossGuard 失效注入实验卡（G2）

- 状态：实验设计 v1（2026-11-19），**8 张卡全部未执行**；用户态可自动化部分已由测试证明
- 角色：失效注入测试工程师
- 关联：`AI_CONTEXT.md` 13.3（失效模式验收清单 1-6）、13.2（G2 定义）；
  `docs/test-plan.md` §4（四要素版本）、§7（G1-G4）；`docs/linux-agent.md` 6、11.3；
  `docs/wfp-driver.md` 8.1（F1-F7）；`docs/release-gates.md` §7（发布证据目录）

三条纪律（对应本任务的禁止条款）：

1. **禁止只写"预期正常"**：每张卡的判据必须可测量（计数、指纹、退出码、时序误差），
   出现"预期正常/看起来正常"即视为该卡无效。
2. **必须留证**：证据落到 `evidence/FI-<nn>/<UTC 时间戳>/`，缺 `verdict.json` 的执行按
   "未执行"处理，不得计入通过。
3. **禁止发布后补测**：失效注入是**发布前置**条件；发布候选上未执行的卡 = G2 不成立 =
   阻断发布（与 `docs/release-gates.md` 的 RG 门禁同级）。

本文受 `internal/archtest/failure_test.go` 的 `TestFailureInjectionCardsAreComplete` 保护：
每张卡必须 7 列齐全、证据列指向 `evidence/`、判据列不得出现"预期正常"类措辞、
8 张卡必须全部出现在 13.3 覆盖表与 G2 对应表中。文档写虚，CI 直接失败。

## 1. 预设行为（判据的基准）

判据不能凭直觉写"应该 fail-closed"，必须先声明该卡的**预设**，再判断实测是否符合预设。
预设本身也是被测对象：若预设是 fail-open（如 FI-08 的重启场景），"实测 fail-open"不是缺陷，
但**必须**作为缺口记录并阻断发布，不得反过来粉饰成"符合预期即通过"。

| 场景 | 预设 | 依据 | 实测不符即判定 |
| --- | --- | --- | --- |
| Agent 进程崩溃／僵死 | fail-closed：内核持有的规则集保持不变 | nftables 规则由内核持有，进程退出不卸载表 | G2 失败（放行面变宽） |
| 候选策略切断管理通道 | 到点自动回滚并恢复管理可达 | `nft-rollback.timer` 独立于 Agent 进程 | G1 失败（"回滚已武装"不成立） |
| 管理面不可达 | 维持最后已确认策略，重连拒绝降级 | `version` 单调 + `expectedVersion` 校验 | G1、G2 同时失败 |
| 规则集漂移 | 必须报 `ruleset drift detected` | `chain cgmeta` 指纹是唯一真相来源 | G2 失败（检测失效） |
| 驱动蓝屏后重启 | 无残留 filter（`FWPM_SESSION_FLAG_DYNAMIC`） | 会话随驱动卸载关闭 | G2 失败（残留 filter 叠加策略） |
| 整机崩溃／重启 | **代码已补，真实重启证据待补** | `ConfirmApply` 持久化 `applied.nft` + SHA-256；`crossguard-restore.service` 在 network-pre 前校验并加载 | 未完成真实断电/重启演练前，仍不得作为 G2 pass 证据 |

## 2. 实验卡

列定义按任务书固定：编号 / 故障 / 手段 / 指标 / 判据 / 证据 / 门禁映射。
`<ts>` 为 UTC 时间戳（`yyyyMMddTHHmmssZ`）。

| 编号 | 故障 | 手段 | 指标 | 判据 | 证据 | 门禁映射 |
| --- | --- | --- | --- | --- | --- | --- |
| FI-01 | Linux Agent 进程崩溃（信号级） | 三个时机各注入一次：① 已确认后空闲期 `systemctl kill -s SIGKILL serverfw`；② 阶段 2b 之后（candidate 已加载、timer 已武装）`kill -9 $(pidof serverfw)`；③ `Probe` 进行中杀进程；变体 `kill -SEGV` | `nft list ruleset` 与 `nft list table inet cg` 前后快照（规则条数、`cgmeta` 指纹）、未放行与已放行端口探针结果、`systemctl is-active nft-rollback.timer`、`HealthCheck` 输出、journald 中是否出现 `flush ruleset` | 三个时机的规则集与指纹逐字节不变、规则数等于最后确认版本、未放行端口仍被拒；不得出现空规则集或 flush；武装期 timer 仍 active，重启 Agent 后 `HealthCheck` 报 `armed but no session is tracked` 且不覆盖 | `evidence/FI-01/<ts>/`（meta.json、before 与 after 的 ruleset、probe.log、timeline.log、verdict.json） | G2（②③ 同时映射 G1） |
| FI-02 | Linux Agent 僵死（进程在但不推进） | ① 已确认后 `kill -STOP $(pidof serverfw)`；② 阶段 2b 窗口内 STOP，让"timer 已武装 + 进程僵死"并存；③ cgroup v2 freezer `cgroup.freeze=1`；恢复用 `SIGCONT` | `systemctl show serverfw -p WatchdogUSec`（当前 unit 未配置 watchdog）、`systemctl list-timers nft-rollback.timer`、到点前后指纹、管理面 probe 超时值、SIGCONT 后是否重复 apply | 预设：僵死不得阻止回滚 —— 2b 场景到点后指纹必须回到 apply 前、443 恢复可达；SIGCONT 后 Agent 不得二次 apply 或覆盖已回滚的规则集；空闲期僵死不改变规则集。无 systemd watchdog 时僵死进程不会被自动重启，唯一兜底是 timer，必须显式记录 | `evidence/FI-02/<ts>/`（`systemctl show` 原文、timer 状态、SIGCONT 前后 ruleset） | G1、G2 |
| FI-03 | 定时回滚超时（候选策略切断管理通道） | 候选策略内加一条 deny 443/tcp 入向（位于 `table inet cg`，与 `rollback.nft` 同作用域），使外部探针必失败；备选：建 `table inet cgtest` 并由同一 harness 在观测后 `nft delete table inet cgtest` 清理。**禁止**用 `iptables -I INPUT` 模拟：`rollback.nft` 只做 `destroy table inet cg` 重建，不覆盖 `filter` 表，通道不会恢复 | `systemctl list-timers nft-rollback.timer`、`journalctl -u nft-rollback.service`、到点前后 live 指纹与规则数、443 连通性、审计中 `PrepareSafeApply`／`Probe`／`AbortApply` 的时间戳 | `Probe` 失败后**不得**出现 `systemctl stop nft-rollback.timer`；到点后 live 指纹必须回到 apply 前、443 恢复可达；`rollback.nft` 能一次 `nft -f` 加载成功（先用 `nft --check` 验）；全程无 `flush ruleset`；到点时刻误差 ≤ 10s | `evidence/FI-03/<ts>/`（timer 列表、journal、到点前后 ruleset、探针时间线、verdict.json） | G1、G2 |
| FI-04 | 管理面断连／网络分区 | ① 停掉管理面进程；② hypervisor link down；③ `table inet cgtest` 丢弃管理网段；持续 ≥15 分钟，期间从第二个管理客户端重放一次 version 更旧的 apply | Agent 日志与审计（是否 stop timer／回滚）、`GetStats` 的 `policyName`／`version`／`lastReloadUtc`、live 指纹、重连后 apply 响应码、`GET /api/v1/agents/{id}` | 已确认策略全程生效（无 timer 武装、无回滚）；旧版本 apply 在重连后必须返回 409 且审计留痕，不得静默对齐；管理面 Store 为内存实现（重启丢策略与审计链），故"离线期审计缺失"可接受，但 Agent 侧日志必须完整 | `evidence/FI-04/<ts>/`（agent 日志、审计导出、重连前后 apply 响应、指纹） | G1、G2 |
| FI-05 | nftables 规则集漂移 | ① `nft delete rule inet cg input handle <N>`；② `nft flush chain inet cg input`；③ 用**无** `cgmeta` 注释的旧产物覆盖整表 | `CheckDrift` 返回值、`GET /api/v1/agents/{id}/drift`、live 与期望指纹、审计 drift 事件、告警是否送达 | 三种注入都必须返回 `ruleset drift detected`，不得返回 OK；无 marker 的旧产物必须报 drift（升级窗口的期望行为）；漂移后不得自动"修复"掩盖（只能显式重新下发）；`/drift` 当前是拉取式，卡内必须记录"人工/外部巡检触发"这一限制 | `evidence/FI-05/<ts>/`（三种注入的 ruleset 快照、drift 响应体、审计事件） | G2 |
| FI-06 | Windows 驱动蓝屏后重启残留 | `CG_FAULT_INJECT` 构建，在 `CommitTransaction` 之后、`ConfirmApply` 之前触发 `KeBugCheckEx`（或 NotMyFault）；变体：整机断电、`sc stop cgcallout` 后重启 | 重启前后 `netsh wfp show filters file=<xml>` 中 CrossGuard sublayer 与 filter 计数、`CG_IOCTL_GET_STATUS`、`sc query cgcallout`、ETW `cg.drain.*`、失败时 `!analyze -v` 与 `!wdfkd.wdflogdump cgcallout` | 依赖 `FWPM_SESSION_FLAG_DYNAMIC`（drivers/wfp/cgdriver.c:367）：重启后 BFE 中 CrossGuard filter 数必须为 0、无 orphan pending；重新下发后 filter 数必须等于规则数（不多不少）；卸载路径无 `cg.drain.incomplete`；任何残留即 G2 失败 | `evidence/FI-06/<ts>/`（before 与 after-reboot 的 filters XML、dump、ETL、verdict.json） | G2 |
| FI-07 | WFP ALE pending 被第三方终结 | `CG_FAULT_INJECT` 构建 + `CG_IOCTL_TEST_ABORT_FLOW` 主动拆 flow，模拟第三方 `flowDeleteFn`；`CgFaultCompleteDelayUs=200000` 造"判定已定、尚未完成"窗口；`CgFaultDeleteDelayUs=0` 复现持锁拆除；F3 场景循环 10k 次；Driver Verifier 开 Special Pool 与 Pool Tracking | `CG_STATUS_REPLY` 的 `Completed`／`Suppressed`／`Pending`／`Timeouts`／`OverflowDrops`／`AssociateFailures` 前后快照、ETW `cg.pend.*` 序列、`!analyze -v`、`!wdfkd.wdflogdump` | `Completed + Suppressed == 总 pend 数`；被抑制 flow 在 ETW 中**没有** `cg.pend.completed`；`FwpsCompleteOperation0` 只能从 `CgCompletePending` 单一出口调用（drivers/wfp/cgpend.c:25）；Rundown 必须已初始化（cgpend.c:76）；10k 次循环无死锁、无 use-after-free、无 bugcheck；超时用例 `Timeouts +1` 且连接判 BLOCK（fail-closed） | `evidence/FI-07/<ts>/`（ETW 转 JSON、状态快照、dump、Driver Verifier 报告） | G2 |
| FI-08 | 整机崩溃／重启后的策略持久化（13.3 未覆盖，本卡新增） | `sysctl -w kernel.sysrq=1` 后 `echo c > /proc/sysrq-trigger`，或硬断电；重启后**不做**任何手工下发，直接观测 | 重启后 `nft list ruleset`、`systemctl is-active crossguard-restore.service`、`systemctl status serverfw`、`HealthCheck` 输出、未放行端口探针 | **代码修复**：`ConfirmApply` 在 disarm 后持久化 `applied.nft` + `.sha256`；restore unit 在 `network-pre.target` 前校验 checksum、`nft --check` 后加载；缺文件/校验失败加载 fail-closed 应急表。**仍不得**在真实重启演练前标 G2 pass；需补 `evidence/FI-08/<ts>/`（重启前 ruleset、重启后 ruleset、restore journal、未放行端口探针、verdict.json） | `evidence/FI-08/<ts>/`（重启前后 ruleset、restore journal、未放行端口探针、verdict.json） | G2（证据未闭环） |

## 3. 与 AI_CONTEXT 13.3 六项清单的覆盖

| 13.3 项 | 验收问题 | 实验卡 | 现状（2026-11-19） |
| --- | --- | --- | --- |
| 1) Agent 进程崩溃 | 规则集是否继续生效、是否被清空（等价 fail-open） | FI-01 | **未闭环**：检测路径有 `TestHealthCheckFlagsOrphanArmedTimer`、`TestStaleTimerIsDiagnosedNotOverwritten`，崩溃存活本身需真实主机 |
| 2) 定时回滚超时 | 管理通道不可达时是否按时自动恢复 | FI-03 | **未闭环**：`TestProbeFailureAbortsAndKeepsRollbackArmed`、`TestRollbackScriptIsScopedAtomicRestore`、`TestPrepareRefusesUnloadableRollback` 只证"武装/不拆/可加载"，真实计时需 systemd 主机 |
| 3) 驱动蓝屏后重启残留 | 是否残留 WFP filter、数量是否等于最后确认版本 | FI-06 | **未闭环**：需 WDK 目标机 + Driver Verifier；用户态仅有协议测试 |
| 4) 管理面不可达 | Agent 是否独立运行、重连是否拒绝降级 | FI-04 | **未闭环**：`TestHTTPApplyRefusesOfflineAgent`、`TestHTTPApplyStaleVersion` 覆盖拒绝路径，真实分区与 15 分钟自治未跑 |
| 5) 规则集 drift | 是否检测到指纹不匹配并告警 | FI-05 | **部分闭环**：`TestCheckDriftReadsTheKernelPersistedMarker`、`TestFingerprintMarkerIsPersistedAsRuleComment` 证明检测；周期巡检无调度器（拉取式），"自动告警"未闭环 |
| 6) ALE pending 被第三方终结 | `FwpsCompleteOperation0` 是否被正确阻止、无悬空指针 | FI-07 | **未闭环**：内核侧 F1-F7 需 `CG_FAULT_INJECT` 构建 + 目标机 |
| 13.3 未覆盖（本卡新增） | 进程僵死（非崩溃）时是否仍能回滚 | FI-02 | **未闭环**：仓库无 systemd watchdog 配置，僵死唯一兜底是 timer，需实测 |
| 13.3 未覆盖（本卡新增） | 整机崩溃/重启后规则集与 timer 是否仍在 | FI-08 | **代码已修，证据未闭环**：applied.nft/checksum + crossguard-restore.service 已接入；真实重启/断电演练未跑，仍不能标 G2 pass |

## 4. 与 G2 的逐项对应

G2 原文要求：*数据面进程崩溃/僵死、管理面不可达、驱动蓝屏恢复后，系统的网络行为符合预设的
fail-closed/fail-open 策略，且有自动化测试证明*（`AI_CONTEXT.md` 13.2）。逐项对应如下：

| G2 子条件 | 覆盖卡 | 已自动化的部分 | 只能在实验室证明的部分 | 结论 |
| --- | --- | --- | --- | --- |
| 数据面进程崩溃 | FI-01 | 孤儿 timer 诊断、状态机越序拒绝、失败不拆回滚网 | 内核持有规则集不变、探针仍被拒、无 flush | **不成立**（缺实机证据） |
| 数据面进程僵死 | FI-02 | 无（watchdog 未配置，仓库无对应测试） | timer 到点回滚、SIGCONT 后不重复 apply | **不成立**（无任何证据） |
| 管理面不可达 | FI-04 | 离线拒绝、版本单调、drift 需已确认策略 | 15 分钟自治、真实断链、重连 409 与审计 | **不成立**（缺实机证据） |
| 定时回滚超时（G1 主责，G2 观察数据面恢复） | FI-03 | 探针失败后不拆回滚网、状态机越序拒绝、`rollback.nft` 作用域恢复可加载 | 到点自动恢复的真实计时与误差 ≤ 10s | **不成立**（缺实机计时证据） |
| 驱动蓝屏恢复 | FI-06、FI-07 | 用户态协议与 rollback 语义 | filter 残留计数、pending 竞态 10k 次、无 UAF | **不成立**（缺 WDK 目标机） |
| 规则漂移 | FI-05 | 指纹解析与 drift 判定 | 三种注入下的告警送达与巡检调度 | **部分成立** |
| 重启后行为 | FI-08 | 无 | fail-open 事实取证 | **不成立且为已知缺口** |

**G2 总结论：不成立。** 六项里只有"漂移检测"有部分自动化证据，其余五项全部依赖实验室。
任何"G2 已满足"的说法，在缺少第 6 节证据目录的情况下都不成立。

## 5. 失败回退（人工恢复步骤）

每张卡的判据不满足时按本表处置；**恢复动作本身也要留证**（放入同一 `<ts>` 目录的
`recovery/` 子目录），否则事后无法区分"恢复了"与"重装了一次"。

| 卡 | 自动回退是否应触发 | 人工恢复步骤 | 何时判定为事故 |
| --- | --- | --- | --- |
| FI-01 | 武装期应触发（timer 到点） | 若规则集为空：先 `systemctl stop nft-rollback.timer` 防二次触发，再 `nft -f /var/lib/crossguard/rollback.nft`（作用域恢复，步骤 2b 已用 `nft --check` 证可加载）；`snapshot.ruleset.nft` 只是审计副本，**不可**用 `nft -f` 重放；禁止 `flush ruleset` 或留空规则集收场 | 观测到空规则集或放行变宽 |
| FI-02 | 武装期应触发；空闲期无回退需求 | 先 `SIGCONT` 观察是否自愈；不自愈则 `systemctl restart serverfw` 并由管理面重新下发最后确认版本；记录 `systemctl show -p WatchdogUSec` 说明为何未被自动重启 | SIGCONT 后重复 apply 或覆盖已回滚规则集 |
| FI-03 | **必须**触发（`nft-rollback.timer` 到点） | 到点未恢复时：带外控制台登录 → `systemctl list-timers` 查计时 → 手动 `nft -f rollback.nft` → 仍失败则从管理面重发最后确认版本；事故判定为 G1 失败 | `Probe` 后 timer 被 stop，或到点未回滚 |
| FI-04 | 不触发（已确认策略不应被回滚） | 管理面恢复后先比对 `version`，用 409 证据定位越权客户端；若发生降级覆盖，立即 `Rollback` 到上一版本并冻结 apply 权限 | 旧版本覆盖成功或审计无声 |
| FI-05 | 不触发（漂移不自动改写） | 保全 `nft list ruleset` 与 `cgmeta` 指纹 → 判定人为/攻击/旧产物 → 由管理面显式重发；攻击场景按安全事件流程处理 | 漂移被静默修复或未告警 |
| FI-06 | 不触发（驱动卸载即清 filter） | `sc stop cgcallout` → 安全模式导出残留 filter → 清理并保留 `!analyze -v` 与 `!wdfkd.wdflogdump`；残留即阻断发布 | 重启后 filter 数不为 0 |
| FI-07 | 超时应判 BLOCK（fail-closed） | 停用数据面 `sc stop cgcallout`；回退到上一签名驱动版本；保全 ETL 与 dump | 出现 bugcheck、UAF、`cg.drain.incomplete` |
| FI-08 | 不触发（fail-open 场景） | 重启后先手工恢复服务与策略（管理面重发或 `nft -f` 最后确认产物），再把该场景作为缺口提交修复；**不得**把"手工恢复成功"记成"fail-closed 成立" | 重启后无过滤且无告警（当前即此状态） |

## 6. 证据留存

### 6.1 目录与文件

```
evidence/FI-<nn>/<yyyyMMddTHHmmssZ>/
  meta.json        # 见 6.2
  timeline.log     # 见 6.3
  before/          # 注入前的原始输出（ruleset、filters XML、GET_STATUS、探针）
  after/           # 注入后的同一批命令原始输出（命令必须与 before 完全一致）
  recovery/        # 人工/自动恢复过程的输出（未触发回退时写 "not required" 与原因）
  raw/             # ETL 转 JSON、dump、journal 导出、审计链导出
  verdict.json     # 见 6.4
  SHA256SUMS       # 上面全部文件的哈希，最后生成
```

### 6.2 meta.json 必备字段

`card`、`commit`、`build`（是否 `CG_FAULT_INJECT`）、`host`（主机名与机型）、`os`（`uname -a` /
`winver`）、`kernel_or_driver_version`、`nft_version`（Linux）、`driver_sig`（Windows，`signtool`
主体）、`policy_name`、`policy_version`、`fingerprint`、`operator`、`reviewer`、`started_utc`、
`ended_utc`、`commands`（注入与观测的命令原文）。

### 6.3 timeline.log 行格式

```
<UTC ISO8601 毫秒>Z <事件> <来源> <关键数值>
```

例：`2026-11-19T03:41:07.512Z timer_armed audit PrepareSafeApply fingerprint=cg1-...`

时间线必须能让第三方只读日志就复原"哪一秒发生了什么"，不允许只写结论。

### 6.4 verdict.json 结构

```json
{
  "card": "FI-03",
  "preset": "fail-closed-with-recovery",
  "verdict": "pass | fail | gap",
  "criteria": [
    {"id": "no-timer-stop-after-probe-failure", "pass": true, "observed": "timer active until 03:46:02Z"},
    {"id": "rollback-within-10s", "pass": true, "observed": "fired at +299.4s"}
  ],
  "evidence_sha256": "…",
  "notes": "…"
}
```

`verdict` 只能是 `pass`/`fail`/`gap` 三值：`gap` 专用于 FI-08 这类"实测与预设一致但预设本身是
已知缺口"的场景，**不得**用 `pass` 掩盖。

### 6.5 探针与导出命令（前后必须一致）

```bash
# Linux 连通性（未放行端口应 refused/timeout，已放行应 open）
nc -z -w2 10.0.0.5 443; echo "exit=$?"
# 规则集与指纹
nft list table inet cg > after/ruleset.txt; nft --check -f /var/lib/crossguard/rollback.nft
# 计时与单元状态
systemctl list-timers nft-rollback.timer --all; systemctl show serverfw -p WatchdogUSec
```

```powershell
# Windows 过滤器导出与驱动状态
netsh wfp show filters file="$PWD\after\filters.xml"
sc.exe query CgCallout
Test-NetConnection -ComputerName 10.0.0.5 -Port 443 -InformationLevel Quiet
```

## 7. 执行环境与纪律

| 卡 | 执行环境 | 前置条件 |
| --- | --- | --- |
| FI-01、FI-02、FI-03、FI-05 | Linux VM（Ubuntu 22.04/24.04 或 Debian 12，nft ≥ 0.9.8，systemd ≥ 249） | 已确认策略的主机；`nft --check` 通过的 `rollback.nft`；带外控制台 |
| FI-04 | Linux VM 两套网络（管理网 + 业务网）+ 可断链的 hypervisor | 管理面实例、第二个管理客户端、15 分钟窗口 |
| FI-06、FI-07 | Windows 目标机（Win10 1809+/Server 2019+，`testsigning off`）+ WDK 构建机 | `CG_FAULT_INJECT` 签名构建、Driver Verifier（Special Pool + Pool Tracking）、NotMyFault |
| FI-08 | Linux VM + 允许硬断电/`sysrq` | `kernel.sysrq=1`；重启后不做任何手工下发 |

纪律（与禁止条款逐条对应）：

1. **全部在发布候选上执行**：卡执行日必须早于 `gh release create`；发布证据目录
   （`docs/release-gates.md` §7）中缺 `FI-*` 子目录即视为本次发布未做失效注入。
2. **禁止"仅预期正常"**：判据缺数值、`verdict.json` 缺 `criteria` 明细的执行一律作废重跑。
3. **禁止事后补做再回填日期**：`meta.json` 的 `started_utc` 必须早于对应 Release 的
   `published_at`，否则该卡按未执行处理。
4. **失败即阻断**：任一卡 `fail` → G2 不成立 → 阻断发布；`gap` → 写入缺口清单并阻断，直到
   修复方案被批准（FI-08 当前即为 `gap`）。
5. **执行人与复核人分离**：`meta.json` 的 `operator` 与 `reviewer` 不得为同一人；
   复核结论写入 `verdict.json` 的 `notes`。
