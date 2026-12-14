# ADR-0002：WFP pending 操作与 flowDeleteFn 的 rundown 同步

- 状态：已采纳（阶段 0）
- 日期：2026-11-19
- 相关：`AI_CONTEXT.md` 11.1/11.2、`docs/wfp-driver.md` 第 3 节、
  `internal/agent/windows/plane.go` 包注释

## 背景

Windows 数据面使用 WFP callout 驱动做 ALE 层授权。为了让决策由用户态策略引擎给出，
classifyFn 在 `ALE_AUTH_CONNECT_*` / `ALE_AUTH_RECV_ACCEPT_*` 上调用
`FwpsPendOperation0` 挂起连接，等 agent 通过控制设备返回判定后再
`FwpsCompleteOperation0`。

WFP 的公开文档明确：底层 TCP endpoint 被第三方强制拆除（RST、进程被杀、驱动卸载）
时，`flowDeleteFn` 会被调用，但 **`completionContext` 不会被引擎失效化**。此时继续
调用 `FwpsCompleteOperation0` 会操作已释放的 flow 上下文。这是 Linux 侧完全没有的
失效模式（nftables 没有对应语义），因此必须在驱动里自行建立失效协议。

## 决策

1. **pending 与 flow context 绑定**：只有在
   `FwpsFlowAssociateContext0` 成功之后才允许 `FwpsPendOperation0` 的完成路径存在。
   关联失败时，pend 在同一个 classifyFn 调用内立即完成并释放，绝不留下"没有 flow
   上下文的 pending"。
2. **每个 flow 一个 `EX_RUNDOWN_REF`**：`flowDeleteFn` 调用
   `ExRundownCompleted`（用 `InterlockedExchange` 保证一次性），之后任何
   `ExAcquireRundownProtection` 都失败。
3. **完成路径双门**：`CgCompletePending` 必须先
   `ExAcquireRundownProtection` 成功，再在 `PendCtx->Lock` 内复查
   `FlowDeleted == FALSE && State == Pending`，两者都通过才调用
   `FwpsCompleteOperation0`。
4. **判定先入缓存**：`FwpsCompleteOperation0` 会触发引擎立即重新授权，那次
   classifyFn 必须在缓存里找到判定，否则既无法决策也无法再次 pend
   （`STATUS_FWP_CANNOT_PEND`），连接被永久阻塞。

## 后果

正面：

- 拆除与完成之间的所有交错都被覆盖：拆除在获取 rundown 前 → 获取失败；在获取后
  进锁前 → 锁内复查发现；在持锁期间 → 阻塞到完成后只做资源回收。
- 失效路径可观测：`SuppressedCount` + ETW `cg.pend.suppressed_after_flow_delete`
  是可断言的证据，而不是"应该没问题"。

代价：

- 每个 pending 多一次池分配（`CG_PEND_CTX`）和一次引用计数；
- `FwpsCalloutUnregisterById0` 之前必须先
  `FwpsFlowRemoveContext0` 排空所有 flow context，卸载路径变长（
  `CgDrainFlowContexts`，上限 `CG_UNREGISTER_RETRIES × CG_UNREGISTER_DELAY_MS`）；
- 需要故障注入构建（`CG_FAULT_INJECT`）才能稳定复现竞态窗口，测试成本上升。

## 被否掉的替代方案

| 方案 | 为何不采纳 |
| --- | --- |
| 只用 `KSPIN_LOCK` 保护 `completionContext` | 锁无法表达"context 整体已失效"，拆除发生在锁外时仍会完成已死 flow |
| 只用 rundown，不加锁内复查 | 获取与完成之间仍有窗口，拆除可以落在里面 |
| 在 `flowDeleteFn` 里直接 `FwpsCompleteOperation0` | 该回调 IRQL 可能为 DISPATCH，且语义上 flow 已死，完成它等于放行一个不存在的连接 |
| 用 `FwpsFlowRemoveContext0` 的返回值代替失效信号 | 返回值可能是 `STATUS_PENDING`，异步拆除时无法作为同步屏障 |

## 证据

- 代码：`drivers/wfp/cgpend.c`（状态机与双门）、`drivers/wfp/cgcallout.h` 顶部注释
  （P0-1/P0-2 与已核对的 WFP API 事实）。
- 测试：`docs/wfp-driver.md` 第 8 节 F1-F3 用例，断言
  `Completed + Suppressed == 总 pend 数`、ETW 中不存在被抑制 flow 的
  `cg.pend.completed`。
- 工具：Driver Verifier（Special Pool + Pool Tracking）证明无 use-after-free。
