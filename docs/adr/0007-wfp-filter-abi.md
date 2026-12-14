# ADR 0007：WFP 过滤器管理 ABI（B 路线）

- 状态：提议（2026-11-19）
- 前置：ADR-0006（服务器防火墙）、`docs/windows-dataplane.md`（A：用户态 WFP 后端已实现）
- 目标：让自研 WFP callout 驱动具备与 Linux nftables 对等的"快照 → 事务安装 → 看门狗 → 确认/恢复"能力

## 背景

当前 `CG_ABI_VERSION = 2` 只提供 `GET_STATUS`、`GET_PENDING`、`SUBMIT_VERDICT`、
`SET_CONTEXT` 四个 IOCTL；`docs/wfp-driver.md` §5.1 已把过滤器快照/看门狗/事务列为
Phase 1 缺口。更严重的是 `CgLayerSupportsPend` 只允许 `ALE_AUTH_CONNECT`，入向
`ALE_AUTH_RECV_ACCEPT` 在 classify 中被无条件 BLOCK（`drivers/wfp/cgclassify.c`）：
驱动当前不是服务器防火墙。

A 路线已用用户态 `fwpuclnt.dll` 实现了 allow/block 过滤，但缺少内核级看门狗与每规则
计数。B 路线要补的是驱动侧的过滤管理面，而不是再写一个用户态后端。

## 决策

### 1. 过滤判定改为"安装过滤器"，不再依赖 Pend

- 入向与出向都由内核在 ALE 层用 WFP filter 判定（permit/block + weight）；
- callout 只保留给需要深度日志/计数的场景，**不再对入向无条件 BLOCK**；
- 原因：`FwpsPendOperation0` 在 ALE_AUTH_RECV_ACCEPT 上不可用（当前代码在
  `CgLayerSupportsPend` 里已经体现），pend 无法成为入向的判定路径。

### 2. ABI v3：新增 IOCTL

所有新增结构定长、显式 `Reserved`，只追加不改旧布局；`CG_ABI_VERSION` 升到 3。

| IOCTL | 访问 | 输入 | 输出 | 语义 |
| --- | --- | --- | --- | --- |
| `CG_IOCTL_BEGIN_TRANSACTION` (0x804) | WRITE | – | `UINT64 TxId` | 在驱动的 BFE 引擎句柄上 `FwpmTransactionBegin0`；同一时刻只允许一个事务 |
| `CG_IOCTL_INSTALL_FILTERS` (0x805) | WRITE | `CG_INSTALL_FILTERS`（TxId + 计数 + `CG_FILTER_V1[]`） | – | 在事务内删除上一版 CrossGuard 过滤器并添加新过滤器；失败返回具体 `NTSTATUS`，事务由调用方 Abort |
| `CG_IOCTL_COMMIT_TRANSACTION` (0x806) | WRITE | `UINT64 TxId` | – | `FwpmTransactionCommit0`；提交后规则集才是新版本 |
| `CG_IOCTL_ABORT_TRANSACTION` (0x807) | WRITE | `UINT64 TxId` | – | `FwpmTransactionAbort0`；旧规则集不变 |
| `CG_IOCTL_SNAPSHOT` (0x808) | READ | – | `CG_SNAPSHOT_REPLY`（SnapshotId + FilterCount） | 驱动把当前 CrossGuard 过滤器集合序列化到内核内存/文件，返回句柄；快照是恢复的唯一来源 |
| `CG_IOCTL_ARM_WATCHDOG` (0x809) | WRITE | `CG_ARM_WATCHDOG`（SnapshotId + TimeoutMs） | `UINT64 WatchdogId` | 内核定时器（`KeSetTimerEx`/WDF timer）到点后恢复快照；**进程死亡也生效**，这是 B 相对 A 的核心安全属性 |
| `CG_IOCTL_DISARM_WATCHDOG` (0x80A) | WRITE | `UINT64 WatchdogId` | – | 取消定时器；只能在管理探针成功后调用 |
| `CG_IOCTL_RESTORE` (0x80B) | WRITE | `UINT64 SnapshotId` | – | 立即恢复快照（Abort/Rollback 用），幂等 |

### 3. 过滤器结构

```c
typedef struct _CG_FILTER_V1 {
    UINT32 Size;                 /* sizeof(CG_FILTER_V1) + conditions */
    UINT32 Layer;                /* CG_LAYER_INDEX */
    UINT32 Action;               /* CG_VERDICT_PERMIT/BLOCK */
    UINT32 Flags;                /* reserved, must be 0 */
    UINT64 Weight;               /* higher first, same as CompiledRule.Weight */
    UINT32 ConditionCount;
    UINT32 Reserved0;
    /* CG_CONDITION_V1 Condition[ConditionCount]; */
} CG_FILTER_V1;

typedef struct _CG_CONDITION_V1 {
    GUID   FieldKey;             /* FWPM_CONDITION_* */
    UINT32 MatchType;            /* FWP_MATCH_* */
    UINT32 DataType;             /* FWP_UINT8/16/32/RANGE */
    UINT64 ValueLow;             /* network order for addresses/ports */
    UINT64 ValueHigh;
} CG_CONDITION_V1;
```

方向映射与 A 的 `wfp_spec.go` 完全一致：出向 `ALE_AUTH_CONNECT_V4`（local=source,
remote=destination, port=remote），入向 `ALE_AUTH_RECV_ACCEPT_V4`（local=destination,
remote=source, port=local）；IPv6 两个 V6 层无条件 block。

### 4. 失败与卸载语义

- 安装/提交失败：事务 Abort，旧过滤器仍在；看门狗仍武装，到点恢复快照；
- 提交成功但探针失败：`CG_IOCTL_ABORT_TRANSACTION` 已无用（已提交），由看门狗恢复；
- 驱动卸载：`CG_IOCTL_GET_STATUS` 先进入 `halted`，拒绝新事务；恢复看门狗后
  注销 callout；**不得删除 CrossGuard 过滤器再卸载**（那会 fail-open）；若无法恢复，
  保留过滤器并由运维按 runbook 处理；
- 进程死亡：内核看门狗独立于用户态，照常恢复；这是 ADR 要求的安全属性。

## 需要补的测试（B 的出口条件）

1. WDK 构建通过（`WindowsKernelModeDriver10.0` 工具集 + 目标 Windows Server 2019/2022）；
2. Driver Verifier 全项无致命错误；
3. 快照/事务/看门狗在真实 WFP 上的允许/拒绝/回滚演练，证据包含
   `netsh wfp show filters` 前后差异；
4. 失效注入：安装中崩溃、提交后探针失败、进程被杀、驱动卸载、BFE 重启；
5. HLK 预检与签名（WHCP）——没有签名不能称为可交付。

## 与 A 的关系

A（用户态 WFP）已经能过滤，但缺内核看门狗与每规则计数；B 补的是这两项和驱动级
fail-closed。A 的 `wfp_spec.go` 过滤器模型可直接作为 B 的 `CG_FILTER_V1` 编码器，
避免两套规则映射漂移。

## 当前阻塞

本机缺少 `WindowsKernelModeDriver10.0` 工具集（MSBuild 报 `MSB8020`），且当前进程
非管理员，无法加载/测试测试签名驱动。B 的代码必须在一台具备 WDK/HLK 与提权能力的
Windows 测试机上实现并验证；在此之前不把 B 标为已实现。
