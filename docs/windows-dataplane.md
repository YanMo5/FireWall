# Windows 数据面（A：用户态 WFP 后端）

- 状态：**已实现，未在管理员/真实 WFP 写入路径上验证**
- 相关：`internal/agent/windows/wfp_spec.go`、`wfp_windows.go`、`docs/wfp-driver.md`、`docs/adr/0006-server-firewall.md`

## 1. 为什么有这条路线

原来的 Windows 数据面只有 WFP callout 驱动，而驱动 ABI 缺少过滤器快照/安装/事务
IOCTL（`docs/wfp-driver.md` §5.1），且入向 `ALE_AUTH_RECV_ACCEPT` 在 classify 里被
无条件 BLOCK（`drivers/wfp/cgclassify.c`）——它做不了服务器防火墙。

A 路线改用 **Windows 自带的用户态 WFP 管理 API**（`fwpuclnt.dll`）：
`FwpmEngineOpen0` / `FwpmTransactionBegin0` / `FwpmFilterAdd0` /
`FwpmFilterDeleteById0`。不需要自研驱动、不需要测试签名证书，普通 Windows Server 上
以管理员身份即可运行。

## 2. 结构

```
cmd/serverfw serve -local-agent
        │
        ├─ linux  → linuxagent.NftPlane (nftables)
        └─ windows→ windowsagent.WfpPlane
                        │ DriverClient
                        ▼
                 windowsagent.WFPEngine
                        │ fwpuclnt.dll
                        ▼
             WFP ALE_AUTH_CONNECT / RECV_ACCEPT
```

- `WFPEngine` 实现既有的 `DriverClient` 接口，所以 `WfpPlane` 的
  准备 → 武装回滚 → 事务安装 → 探针 → 确认/回滚 状态机完全复用；
- `StagePolicy`（可选接口）把默认动作交给后端，因为 `InstallFilters` 只拿到规则切片；
- 过滤器落在 CrossGuard 自己的 provider + sublayer（sublayer weight 0xFFFF），
  不依赖也不修改 Windows 防火墙的规则；
- 每个策略规则映射到 `ALE_AUTH_CONNECT_V4`（出向）或 `ALE_AUTH_RECV_ACCEPT_V4`
  （入向）：出向 source=本机、destination=远端、port=远端端口；入向反过来；
- 默认动作是一条 weight 0 的 catch-all（deny 或 permit）；规则权重来自
  `CompiledRule.Weight`（1,000,000 - 顺序），WFP 高权重先匹配；
- IPv6 在 `CONNECT_V6` / `RECV_ACCEPT_V6` 上无条件 block：策略语言不能表达 v6，
  静默放行会比文档更宽。

## 3. 回滚与崩溃恢复

- `SnapshotFilters` 记录当前已确认的规则与 filter ID；
- `ArmWatchdog` 先把快照写入 `%ProgramData%\CrossGuard\wfp\rollback.json`，
  再启动用户态定时器；
- 安装在一个 WFP 事务里完成，提交后才写 `state.json`；
- 探针失败/超时 → 定时器或 `AbortApply` 调 `RestoreSnapshot`：删当前 filter、
  重建快照，全程一个事务；
- 进程在"已安装、未确认"窗口崩溃 → 下次启动读到 `rollback.json`，先恢复旧规则；
- 确认成功 → `DisarmWatchdog` 停表并删除 rollback 文件。

**与内核驱动的差异**：没有内核看门狗。进程死亡时定时器消失，已安装的 filter 仍留在
WFP（非 fail-open），但不会自动恢复；下次启动靠 rollback/state 文件收敛。

## 4. 能力与边界

| 能力 | 状态 |
| --- | --- |
| 默认拒绝 / 显式放行 | ✅ 入向/出向 |
| 五元组（协议/地址/端口） | ✅ IPv4；端口区间用 FWP_RANGE |
| 状态化 | ✅ ALE 层本身按连接授权 |
| 事务式下发 | ✅ WFP transaction |
| 快照/回滚/崩溃恢复 | ✅ 用户态实现，见 §3 |
| 每规则命中计数 / 流量采样 | ❌ 用户态 filter 没有计数器；面板会显示“未实现” |
| 洪泛限速 / 暴破封禁 / 畸形包 | ❌ 需要 callout 或动态 filter 引擎，A 不做 |
| 进程/用户维度 | ❌ 与策略层一致：两侧都显式拒绝 |
| 远程 Windows agent | ❌ 仍无 agent 传输层；只支持 `-local-agent` 单机 |
| 管理口自锁检查 | ✅ 与 Linux 共用 `policy.CheckListenerPorts` |

## 5. 运行

必须**以管理员身份**运行；WFP 管理 API 在非管理员下会在创建 provider 时返回
`Access is denied`，serve 会打印警告并继续提供控制面（apply 明确失败，不假装生效）。

```powershell
# 单机：控制台 + Windows 主机过滤
.\serverfw.exe serve -insecure-http -addr 127.0.0.1:8443 `
  -admin-user admin -admin-password '...' `
  -probe-url http://127.0.0.1:8443/healthz -local-agent

# 数据文件（state.json / rollback.json）
#   -data-dir 非空 → <data-dir>\wfp\...
#   否则          → %ProgramData%\CrossGuard\wfp\...
```

启动日志会明确写出 `dataPlane=windows ready=true/false`。`ready=false` 时所有 apply
都会在 plane 解析阶段被拒绝，主机不会被改动。

过滤器不会显示在 Windows 防火墙控制面板里（它们在 CrossGuard 的 WFP sublayer）；
排查用 `netsh wfp show filters`（只读）或 ETW。

## 6. 验证现状（诚实记录）

- 单元测试：策略 → filter 的方向/地址/端口/默认动作/权重转换
  （`TestBuildWFPFiltersMapsDirectionsAndDefault` 等）；
- ABI 测试：`FWPM_FILTER0`/condition/session/sublayer 的**大小与字段偏移**
  （`TestWFPSizes`、`TestWFPOffsets`）；
- 真实引擎：`TestOpenUserlandWFPRefusesWithoutPrivilege`（`CROSSGUARD_WFP_LIVE=1`）
  在本机非管理员下打开了 `fwpuclnt.dll` 引擎，并在 provider 创建处得到
  `Access is denied`，进程没有崩溃；
- **未验证**：管理员下 `FwpmProviderAdd0`/`FwpmSubLayerAdd0`/`FwpmFilterAdd0` 的
  真实过滤效果、事务提交、回滚与探针失败路径。需要一台可提权的 Windows 测试机：
  安装后用两块网卡/一个测试端口做允许/拒绝/回滚演练，并记录
  `netsh wfp show filters` 前后差异。**在这份证据补齐前，不应把 A 称为生产可用。**

## 7. B 的下一步

B 仍是内核路线：给 `drivers/wfp` 补
`SnapshotFilters`/`ArmWatchdog`/`DisarmWatchdog`/`BeginTransaction`/
`InstallFilters`/`CommitTransaction`/`AbortTransaction`/`RestoreSnapshot`
对应的 IOCTL，并把入向改成正向 permit/block（不再无条件 BLOCK）。A 的
`wfp_spec.go` 过滤模型可以直接复用为 B 的内核规则格式。
