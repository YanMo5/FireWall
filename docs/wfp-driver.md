# CrossGuard Windows WFP Callout 驱动：设计与验证契约

本文是 `drivers/wfp` 的实现说明与验收依据，对应 `AI_CONTEXT.md` 11.1/11.2 的
最低工程要求与验收清单第 6 项（ALE 层 pending 操作被第三方终结）。

结论都可以在代码里定位：文中每个小节都标注了实现文件与函数名。

> **定位（ADR-0006）**：服务器防火墙转换以 Linux nftables 为主线，Windows/WFP 保留为
> **一等编译目标、实验性数据面**：每条策略仍必须给出 WFP 编译结果或显式拒绝，但服务器侧
> 主机保护（暴破封禁、内核参数基线）只在 Linux 落地，差异见
> [`docs/server-firewall.md`](server-firewall.md) §4.1。本文的驱动契约与验证要求不因此降低。


## 1. 交付物与文件布局

| 文件 | 内容 | 关键约束 |
| --- | --- | --- |
| `drivers/wfp/cgcallout.h` | ABI（IOCTL、结构体、状态/判定枚举）、GUID、`CG_DEVICE_CTX`/`CG_PEND_CTX`、函数原型 | 顶部注释固化 P0-1/P0-2 与已核对的 WFP API 事实 |
| `drivers/wfp/cgdriver.c` | `DriverEntry`（非 PnP）、控制设备、callout 注册/注销、卸载排空、IOCTL 分发 | INF 侧无 `EvtDeviceAdd`；DYNAMIC BFE 会话 |
| `drivers/wfp/cgclassify.c` | `CgClassifyFn`/`CgNotifyFn`、判定缓存、`CgSubmitVerdict`、`CgReportPending` | classifyFn 不等待、不阻塞、不分配大块内存 |
| `drivers/wfp/cgpend.c` | `CG_PEND_CTX` 生命周期、`CgFlowDeleteFn`、`CgCompletePending`、PASSIVE worker、超时 | `FwpsCompleteOperation0` 唯一出口 |
| `drivers/wfp/cglog.c` | ETW provider + 错误日志 + IRQL 安全的延迟环形缓冲 | DISPATCH_LEVEL 只入环形缓冲 |
| `drivers/wfp/cgcallout.inf` | 显式限定 `NTamd64.10.0...17763`（Win10 1809 / Server 2019 起） | 无未标注 OS 版本的安装节 |

驱动是 **KMDF 非 PnP 驱动**（`WdfDriverInitNonPnpDriver`）：WFP 是已存在的过滤
引擎，驱动不挂在任何设备栈上，因此没有 `EvtDeviceAdd`，由 `DriverEntry` 显式创建
控制设备并注册 callout。

## 2. 加载与卸载顺序

加载（任一步失败即卸载，进程/驱动状态为 `halted`）：

```
DriverEntry
  WdfDriverCreate(WdfDriverInitNonPnpDriver)      // 无 EvtDeviceAdd
  CgLogInitialize()                               // EtwRegister，失败不阻塞
  CgCreateControlDevice()                         // DACL: SYSTEM + Administrators
      CgInitializeDeviceCtx()                     // PendLock/CacheLock/WorkItem/链表
      WdfIoQueueCreate(Parallel)                  // IOCTL 队列
  g_CgDeviceCtx = ctx                             // 先发布，再注册 callout
  CgRegisterCallouts()
      FwpsCalloutRegister3 x4                     // classify/notify/flowDelete
      CgRegisterEngineObjects()                   // DYNAMIC 会话 + sublayer + filter x4
  CgSetState(Ready)
```

卸载顺序是它的镜像，且每一步都是"先阻断新工作，再拆旧工作"：

```
CgEvtDeviceCleanup
  State = Halted; ShuttingDown = 1; g_CgDeviceCtx = NULL   // classifyFn 立即 fail-closed
  CgDrainFlowContexts()                                    // 移除所有 flow context
  CgUnregisterCallouts()                                   // 关 BFE 会话，再逐层注销 callout
  WdfWorkItemFlush(PendWorker)                             // 最后一个 worker 可能还在 Complete
  CgLogTerminate()
```

**为什么必须先排空 flow context**：`FwpsCalloutUnregisterById0` 在仍有 flow
context 关联时返回 `STATUS_DEVICE_BUSY`；把注销放进"重试直到成功"的循环而不先
移除上下文，只会把卸载拖到超时，然后在已释放的代码上继续被 WFP 调用。

**为什么注销前先关 BFE 会话**：注册阶段用 `FWPM_SESSION_FLAG_DYNAMIC`，关闭
句柄即删除自建的 sublayer/callout 对象/filter，不会在 BFE 里留下指向已卸载驱动的
filter（`AI_CONTEXT.md` 失效清单第 3 项）。

## 3. P0-1：pending 操作的 rundown 生命周期

### 3.1 状态机（一个 `CG_PEND_CTX`）

```
                 CgClassifyFn/CgClassifyPending
                 FwpsPendOperation0 成功
                              |
                              v
                    +-------------------+
                    | CgPendStatePending|  RefCount = 2
                    |  Ref=assoc+worker |  (association + worker)
                    +---------+---------+
                              |
        +---------------------+----------------------+
        |                                            |
   CgFlowDeleteFn                              CgCompletePending
   (RST / 第三方拆除 /                         (verdict 到达 / 超时)
    FwpsFlowRemoveContext0)                          |
        |                                            |
        | ExRundownCompleted (一次性)                | ExAcquireRundownProtection
        | State = Suppressed                         | + 持 Lock 检查 FlowDeleted
        | KeSetEvent(DecisionEvent)                  | State = Completed
        | Release(association ref)                   | FwpsCompleteOperation0(context)
        |                                            | Release(worker ref)
        v                                            v
  Suppressed（禁止完成）                       Completed（已交给引擎复核）
```

`Suppressed` 是终态：`CgCompletePending` 之后只会在 `ExAcquireRundownProtection`
失败或 `FlowDeleted != FALSE` 时进入它，两条路径都不会调用
`FwpsCompleteOperation0`。

### 3.2 五条不变式

| 编号 | 不变式 | 实现位置 |
| --- | --- | --- |
| I1 | pending 操作只与 flow context 一起创建：`FwpsPendOperation0` 后紧跟 `FwpsFlowAssociateContext0`，关联失败立刻在同一次调用里完成并释放 | `cgclassify.c::CgClassifyPending` |
| I2 | `FwpsCompleteOperation0` 只有一处调用点，且必经"rundown 获取 + 持锁复查"双门 | `cgpend.c::CgCompletePending` |
| I3 | flow-delete 通知只把状态推进到 `Suppressed`，绝不阻塞、不等待、不访问用户态 | `cgpend.c::CgFlowDeleteFn` |
| I4 | 任何时刻都不持 `PendCtx->Lock` 调用 `FwpsFlowRemoveContext0`（该调用可能同步回调 flowDeleteFn） | `cgdriver.c::CgDrainFlowContexts`、`CgHandleTestAbortFlow` |
| I5 | `ExRundownCompleted` 对每个 context 只执行一次（`InterlockedExchange` 保护），避免 `STATUS_INVALID_PARAMETER` | `cgpend.c::CgPendCtxRetire` |

### 3.3 为什么必须是"rundown + 锁"两道门

WFP 在底层 TCP endpoint 被第三方强制拆除（RST）后**不会**使 `completionContext`
失效，继续调用 `FwpsCompleteOperation0` 会命中已公开确认的竞态。单靠锁不够：锁
只能覆盖临界区，无法表达"这个 context 整体已经不可用"；单靠 rundown 也不够：
`ExAcquireRundownProtection` 与 `FwpsCompleteOperation0` 之间仍有一个窗口，拆除
可以落在里面。两者组合后：

- 拆除发生在获取 rundown 之前 → 获取失败，直接计 `SuppressedCount`；
- 拆除发生在获取之后、进锁之前 → 进锁复查 `FlowDeleted`，抑制；
- 拆除发生在持锁期间 → 它阻塞在 `PendCtx->Lock` 上，等完成动作结束后才运行，
  此时 `State != Pending`，只做资源回收。

### 3.4 锁序（违反即死锁）

| 顺序 | 锁 | 说明 |
| --- | --- | --- |
| 1 | `CG_DEVICE_CTX::PendLock` | `ActiveList`/`PendQueue`/`AssocList`/计数 |
| 2 | `CG_DEVICE_CTX::CacheLock` | 判定缓存（`CgSubmitVerdict` 持 1 再取 2） |
| 3 | `CG_PEND_CTX::Lock` | `State`/`FlowDeleted`，持有期间可调用 `FwpsCompleteOperation0` |

`CgFlowDeleteFn` 走 1 → 3；`CgCompletePending` 只取 3；`CgSubmitVerdict` 走
1 → 2。三条路径互不反转，所以不会自锁。`PendLock` 与 `CacheLock` 必须是两把锁：
`CgSubmitVerdict` 持 `PendLock` 时调用 `CgVerdictCacheStore`，合并成一把锁即自死锁。

## 4. P0-2：classifyFn 的硬约束与判定交付

`CgClassifyFn`（`cgclassify.c`）在 ALE 层以 `IRQL == DISPATCH_LEVEL` 被调用，
线程上下文任意、可能没有用户态调用者。它只做三件事：

1. 查判定缓存（命中：`PERMIT`/`BLOCK` 直接返回，不 pend）；
2. 未命中：`FwpsPendOperation0` + `FwpsFlowAssociateContext0`，把上下文交给
   PASSIVE worker；
3. 返回 `FWP_ACTION_BLOCK` + `FWPS_CLASSIFY_OUT_FLAG_ABSORB`（pending 的文档前置
   条件）。

第 1、2 步任何失败都 fail-closed（BLOCK，且**不**设置 ABSORB——没有 pend 却
声明"稍后复核"会把连接挂死而不是丢弃）。

判定交付路径（全部在 PASSIVE worker 上）：

```
CG_IOCTL_SUBMIT_VERDICT(flowId, action)
  CgSubmitVerdict
    PendLock -> 按 FlowId 在 ActiveList 找到对应 context
    CgVerdictCacheStore(key, action)     // 先写缓存
    KeSetEvent(DecisionEvent)            // 再唤醒 worker
CgPendWorker -> CgProcessPendingEntry
  查 PendCtx->Verdict / 缓存 -> CgPendWaitForVerdict(500ms) -> 再查缓存
  CgCompletePending  // 缓存写入 already done, 然后 Complete -> 引擎复核 -> 命中缓存
```

**顺序不能反**：`FwpsCompleteOperation0` 会立即触发引擎对同一连接重新授权，那次
`classifyFn` 必须能在缓存里找到判定；否则它既拿不到判定也无法再次 pend
（`STATUS_FWP_CANNOT_PEND`），连接被永久阻塞。这就是"先写缓存、后完成"的原因。

超时（`CG_DECISION_TIMEOUT_MS = 500`）、pending 表溢出（`CG_MAX_PENDING = 512`）、
驱动 `halted`、metadata 缺失、pend/associate 失败：全部按 BLOCK 处理，并各自
累加 `Timeouts`/`OverflowDrops`/`PendFailures`/`AssociateFailures`。
溢出时状态切到 `degraded`，`CG_IOCTL_GET_STATUS` 会把它报给 agent。

## 5. IOCTL ABI 与 Go agent 的对齐

设备接口：`GUID_DEVINTERFACE_CGCALLOUT`，设备名 `\Device\CrossGuardCallout`，
DACL 仅 `SYSTEM` 与 `Builtin\Administrators`。

| IOCTL | 访问位 | 输入 | 输出 | 失败语义 |
| --- | --- | --- | --- | --- |
| `CG_IOCTL_GET_STATUS` (0x800) | READ | – | `CG_STATUS_REPLY` | 不会失败（无输入检查） |
| `CG_IOCTL_GET_PENDING` (0x801) | READ | – | `CG_PENDING_REPLY`（最多 32 条 + 总数） | 缓冲区不足 → `STATUS_BUFFER_TOO_SMALL` |
| `CG_IOCTL_SUBMIT_VERDICT` (0x802) | WRITE | `CG_VERDICT_REQUEST` | – | 无匹配 flow → `STATUS_NOT_FOUND`（判定不生效，连接保持 BLOCK） |
| `CG_IOCTL_SET_CONTEXT` (0x803) | WRITE | `CG_CONTEXT_REQUEST` | – | 字符串超长 → `STATUS_INVALID_PARAMETER` |
| `CG_IOCTL_TEST_ABORT_FLOW` (0x8F0) | WRITE | `CG_VERDICT_REQUEST`（只用 `FlowId`） | – | 仅 `CG_FAULT_INJECT` 构建存在 |

`CG_STATUS_REPLY.State` 与 `internal/agent/windows.DriverStatus` 一一对应：

| 驱动 `CG_STATE` | 值 | Go `DriverStatus` | agent 行为 |
| --- | --- | --- | --- |
| `CgStateHalted` | 0 | `DriverHalted` = `"halted"` | 任何 apply 都视为不安全，拒绝 |
| `CgStateReady` | 1 | `DriverReady` = `"ready"` | 允许继续安全下发流程 |
| `CgStateDegraded` | 2 | `DriverDegraded` = `"degraded"` | pending 溢出过，仍 fail-closed，只允许回滚 |

`CG_STATUS_REPLY` 的计数字段与门槛用途：

| 字段 | 含义 | 验收用途 |
| --- | --- | --- |
| `Pending` | 当前未完成的 `FwpsPendOperation0` | 稳态应回到 0 |
| `Completed` | 已发出的 `FwpsCompleteOperation0` | 与 `Suppressed` 之和 = 总 pending 数 |
| `Suppressed` | 因 flow 已拆除而禁止完成 | 故障注入测试的主断言 |
| `Timeouts` | 判定超时（fail-closed） | 连接抖动时应保持 0 |
| `PendFailures` / `AssociateFailures` | pending 前置失败 | 应保持 0（`CANNOT_PEND` 除外） |
| `OverflowDrops` | 超过 `CG_MAX_PENDING` | 非 0 即 `degraded` |

### 5.1 与 `DriverClient` 的差距（Phase 1 待补）

`internal/agent/windows/plane.go` 的 `DriverClient` 还需要
`SnapshotFilters`/`ArmWatchdog`/`DisarmWatchdog`/`BeginTransaction`/
`InstallFilters`/`CommitTransaction`/`AbortTransaction`/`RestoreSnapshot`。
本阶段 ABI（`CG_ABI_VERSION = 1`）**只实现状态读取与判定交付**，因此：

- 过滤器快照/看门狗/事务这些 IOCTL 尚未定义，agent 侧实现它们是 Phase 1 工作；
- 在不等待内核 ABI 的情况下，`internal/agent/windows/wfp_windows.go` 用**用户态 WFP API**
  （`fwpuclnt.dll`）实现了基础 allow/block 过滤与用户态回滚，见
  [`docs/windows-dataplane.md`](windows-dataplane.md)。它不替代本文的 callout 工程，
  但让 Windows 单机在装不了签名驱动时仍有可用的过滤路径；
- 驱动在 `CG_IOCTL_GET_STATUS` 中已经报告 `State`，agent 可以在这些 IOCTL 落地
  之前用"状态 + 判定"链路做端到端 PoC；
- ABI 结构体一律定长、显式保留字段，后续新增 IOCTL 不改变已有结构的布局，
  `CG_ABI_VERSION` 只在破坏性变更时递增；
- v3 的过滤器管理 IOCTL（快照/事务/看门狗/恢复）设计已冻结在
  [`docs/adr/0007-wfp-filter-abi.md`](adr/0007-wfp-filter-abi.md)，实现与签名是本机
  环境无法完成的下一步（缺 `WindowsKernelModeDriver10.0` 工具集、无提权测试机）。

## 6. 日志：ETW + Windows 事件日志

- Provider：`CG_ETW_PROVIDER_GUID`（名称 `CrossGuard-WFP-Callout`）。
- 事件 `Id` = 数字 `code`，payload 为单条 JSON 字符串，字段名与 Linux agent
  一致：`event`、`level`、`code`、`detail`。
- `level` 取值 `info`/`warn`/`error`，与 ETW 级别
  `TRACE_LEVEL_INFORMATION`/`WARNING`/`ERROR` 同步映射。
- `level=error` 且 `IRQL == PASSIVE_LEVEL` 时，同一条 JSON 作为
  `IO_ERROR_LOG_PACKET.DumpData` 写入 Windows 事件日志（`ErrorCode =
  IO_ERR_INTERNAL_ERROR`，整包上限 255 字节，超长截断但 ETW 侧完整）。
- `DISPATCH_LEVEL`（classifyFn 的失败分支）只写进程内 32 条环形缓冲，由下一次
  `PASSIVE_LEVEL` 调用或 pend worker 刷出；溢出计数不阻塞、不分配。

事件码表：

| code | event | level | 触发条件 |
| --- | --- | --- | --- |
| 4000 | `cg.state` | info/warn | 状态切换 |
| 4001 | `cg.driver.loaded` | info | `DriverEntry` 完成 |
| 4002 | `cg.driver.unloaded` | info | 设备清理完成 |
| 4030 | `cg.control_device.failed` / `cg.callout.register_failed` | error | 加载失败 |
| 4031-4033 | `cg.callout.register_failed` / `engine_open_failed` / `filter_add_failed` | error | 注册失败 |
| 4034 | `cg.callout.unregister_failed` | error | 重试耗尽仍 `STATUS_DEVICE_BUSY` |
| 4035 | `cg.drain.incomplete` | error | flow context 排空超时 |
| 4100 | `cg.pend.completed` | info | 正常完成 |
| 4101 | `cg.pend.refused` | warn | `FwpsPendOperation0` 拒绝（含 `CANNOT_PEND`） |
| 4102/4103 | `cg.pend.suppressed_after_flow_delete` | warn | rundown 已结束 / 锁内发现拆除 |
| 4105 | `cg.pend.timeout_fail_closed` | error | 500ms 内无判定 |
| 4106 | `cg.pend.associate_failed` | error | `FwpsFlowAssociateContext0` 失败 |
| 4110-4112 | `cg.filter.add/delete/other` | info | `notifyFn` |
| 4120 | `cg.verdict.unmatched` | warn | 判定到达时 flow 已不在 |
| 4040 | `cg.context.updated` | info | `CG_IOCTL_SET_CONTEXT` |

## 7. 阶段 0 八周排期（与 `AI_CONTEXT.md` 11.1 对齐）

```
周次   1  2  3  4  5  6  7  8   交付物 / 出口条件
W1    ##                         WdfDriverCreate(NonPnp) + 控制设备 + INF
W2       ##                      Driver Verifier 无致命错误（出口条件 1）
W3          ##                   4 层 FwpsCalloutRegister3 + DYNAMIC 会话 + filter
W4             ##                IOCTL 收发 + 判定缓存 + 环形日志
W5                ##             FwpsPendOperation0/FwpsCompleteOperation0 + flowDeleteFn
W6                   ##          竞态注入 + SuppressedCount 断言（出口条件 2）
W7                      ##       pending 溢出 / 超时 / 卸载排空压力
W8                         ##    HLK 预检子集 + 本文件冻结
```

出口条件（不可用"已实现"替代"已验证"）：

1. 第 4 周：目标 Windows Server 2019 上 `sc start CgCallout` 成功，
   `verifier /standard /driver cgcallout.sys` 连续 24h 无 bugcheck、无泄漏报告；
2. 第 8 周：第 8 节的故障注入矩阵全部通过，且 ETW 里 `cg.pend.completed` 与
   `cg.pend.suppressed_after_flow_delete` 的计数与 `CG_STATUS_REPLY` 完全一致。

## 8. 故障注入测试计划

测试构建定义 `CG_FAULT_INJECT`，额外暴露：
`CG_IOCTL_TEST_ABORT_FLOW`、`CgFaultCompleteDelayUs`（`CgCompletePending` 中
"判定已定 → 尚未完成"的窗口）、`CgFaultDeleteDelayUs`（`CgFlowDeleteFn` 入口）。

### 8.1 用例矩阵

| # | 注入点 | 步骤 | 期望 |
| --- | --- | --- | --- |
| F1 | 判定前第三方拆除 | 建连 → `GET_PENDING` 取 flowId → `TEST_ABORT_FLOW` → 之后 `SUBMIT_VERDICT(allow)` | `Suppressed` +1；`Completed` 不变；ETW 无该 flow 的 `cg.pend.completed`；连接被丢弃 |
| F2 | 判定与完成之间拆除 | `CgFaultCompleteDelayUs=200000`（200ms），判定已写缓存后注入拆除 | `Suppressed` +1，`FwpsCompleteOperation0` 调用次数（ETW `cg.pend.completed`）为 0；无 use-after-free（Driver Verifier） |
| F3 | 拆除时正持 `PendCtx->Lock` | `CgFaultDeleteDelayUs=0`，`CgFaultCompleteDelayUs=0`，高频 F1 循环 10k 次 | 无死锁；`Completed + Suppressed == 总 pend 数` |
| F4 | 判定到达前超时 | 不提交判定 | 500ms 后 `Timeouts` +1，连接 BLOCK，`Pending` 回 0 |
| F5 | pending 溢出 | 并发 600 条未判定连接 | `OverflowDrops > 0`，`State == degraded`，连接全部 BLOCK，无内存增长 |
| F6 | 卸载时有活跃 pending | 不提交判定直接 `sc stop` | 卸载 ≤ `CG_UNREGISTER_RETRIES × CG_UNREGISTER_DELAY_MS`，无 `cg.drain.incomplete`，Driver Verifier 无泄漏 |
| F7 | 关联失败 | 用未注册 callout 的 layerId 触发（测试专用开关） | `AssociateFailures` +1，pend 在同一次调用内完成，`Pending` 不增长 |

### 8.2 每条用例必须同时采集的证据

1. `CG_STATUS_REPLY` 全字段前后快照（`CG_IOCTL_GET_STATUS`）；
2. ETW 会话（`logman start cgtrace -p {7c4b2e63-9a18-4d02-b56f-13c8249a5e01} -o cg.etl -ets`）
   转 JSON 后的 `cg.pend.*` 序列；
3. Driver Verifier 的 `Special Pool` + `Pool Tracking` 报告；
4. 失败时保留 `!analyze -v` 与 `!wdfkd.wdflogdump cgcallout`。

### 8.3 明确不做的事

- 不在 classifyFn 里做任何等待（包括自旋等待判定）：P0-2 的判定交付必须在
  PASSIVE worker 上完成，测试也不允许用"缩短超时"绕过这一点；
- 不用 WinDivert 复现该竞态：WinDivert 不暴露 `completionContext`，无法覆盖
  真实失效路径（`AI_CONTEXT.md` 1.3）。

## 9. HLK 预检清单

| 项 | 命令/测试 | 通过标准 |
| --- | --- | --- |
| 驱动包签名 | `Inf2Cat /os:10_RS5_X64,10_VB_X64...`（按 INF 声明范围） | 无 `22.9` 类错误；`cgcallout.cat` 覆盖所有声明 OS |
| INF 语法 | `InfVerif /w cgcallout.inf` | 0 error（warning 需逐条登记理由） |
| 静态分析 | `Code Analysis for Drivers`（`/analyze /W4`） | 0 warning 视为目标；保留项需有抑制说明 |
| Driver Verifier | `verifier /standard /driver cgcallout.sys` + 24h 压测 | 无 bugcheck、无泄漏、无 IRQL 违规 |
| Stress | HLK `DF - Sleep With IO Before And After`、`WFP Callout Stress`（若目标列表包含） | 全部 pass |
| Fuzz | HLK `Security - Fuzz` / ioctl fuzzing（Random IOCTL） | 无 bugcheck；非法 IOCTL 返回 `STATUS_INVALID_DEVICE_REQUEST` |
| 卸载/重载 | 1000 次 `sc stop`/`sc start` 循环 | 无 `cg.drain.incomplete`，BFE 无残留 filter（`netsh wfp show filters`） |
| 静态签名 | WHCP submission 前的 EV 签名 + attestation 签名 | `signtool verify /kp /v` 通过 |
| 事件日志 | 触发一次 `cg.pend.timeout_fail_closed` | 事件查看器中存在对应记录，`DumpData` 为 JSON |

HLK 的完整运行需要自建 controller + 目标机（`AI_CONTEXT.md` 11.1），阶段 2 结束
前只要求上表的前 5 行通过。

## 10. 已知限制（当前阶段）

### 10.0 本轮审计修复（ABI 2）

- **关联→入队窗口的 UAF**：`CG_PEND_CTX` 创建时即取两个引用（关联引用 + 调用方
  引用），关联引用在 `FwpsFlowAssociateContext0` 之前取得。此前 flow 在关联与入队
  之间被拆除时，`flowDeleteFn` 会把引用降到 0 并释放，classify 随后仍向该内存入队；
  现在该窗口内内存始终有效，入队失败路径按「完成 → 释放调用方引用 → 摘除上下文」
  的顺序释放，不再有双重释放。
- **入站不再假装可挂起**：`FwpsPendOperation0` 只在 ALE_AUTH_CONNECT / ALE_AUTH_LISTEN /
  ALE_RESOURCE_* 上合法。驱动仍在 ALE_AUTH_RECV_ACCEPT 上注册（避免被旁路），但
  classify 对该层直接 BLOCK 并累加 `UnsupportedLayers`；入站放行需要包层 + 重注入，
  属于 Phase 1，在此之前「入站全阻断」是显式的 fail-closed 行为而不是静默放行。
- **迟到判定不再覆盖 fail-closed 结论**：`CgSubmitVerdict` 在 `PendCtx->Lock` 内检查
  状态，已 Completed/Suppressed 或 flow 已拆除时不写判定缓存，只记 `cg.verdict.late`。
- **卸载失败不再被吞掉**：`FwpsCalloutUnregisterById0` 重试耗尽后保留
  `CalloutRegistered` 标志并把 `UnregisterFailed` 置 1，状态查询可读到。
- **单 worker 串行**：pend 队列由一个 PASSIVE work item 依次处理，每条约 500ms
  等待，队列满时第 n 条最坏等 n×500ms（512 条 ≈ 4 分钟）。多 worker 化属于
  Phase 1；在此之前 `CG_MAX_PENDING` 是唯一的背压阀门。
- 上述 C 改动**未在本机编译验证**（无 WDK），首次构建请按 10.1 执行。


1. **未在本机编译验证**：当前会话没有 WDK / Windows Server 目标机，代码按
   WDK 10.0.22621 + KMDF 1.15 契约编写；首次编译请在装有 WDK 的机器上执行：

   ```
   msbuild driver\wfp\cgcallout.vcxproj /p:Configuration=Release /p:Platform=x64
   ```

   故障注入构建加 `/p:PreprocessorDefinitions="CG_FAULT_INJECT;%(PreprocessorDefinitions)"`；
   产物在 `driver\wfp\build\x64\Release\`（`.sys` + `.inf` + `.cat`）；
2. **IPv6 别名处理**：`CG_FLOW_KEY` 用完整 16 字节，未做 IPv4-mapped 归一化，
   同一连接可能以两种键各 pend 一次（只影响缓存命中率，不影响安全语义）；
3. **判定缓存的失效**：以 30s TTL 过期；`CG_IOCTL_SET_CONTEXT` 在 `Version` 变化时
   调用 `CgVerdictCacheFlush` 整体清空，因此策略变更后没有旧判定残留窗口（同版本
   重复下发不清空，这是有意的）；
4. **进程/用户维度**：`ALE_APP_ID` 与用户 SID 尚未进入 `CG_FLOW_KEY`，与
   `docs/policy-engine.md` 声明的"两侧数据面均未实现"一致；
5. **ABI 缺口**：见 5.1，快照/看门狗/事务 IOCTL 是 Phase 1 工作。
