# ADR-0003：管理面下发编排只经由 `platform.Engine`，绝不自建第二条下发路径

- 状态：已采纳（阶段 0）
- 日期：2026-11-19
- 相关：`AI_CONTEXT.md` 7（红线 1）、8.2、10.2；`docs/management-api.md` 第 5 节；
  `internal/management/server.go` 包注释

## 背景

红线 1 规定：任何改变主机防火墙状态的调用都必须经过 `platform.Engine.Apply`，它会

1. 校验 notarised SafetyTicket（不是调用方随手构造的票）；
2. 先武装回滚（`PrepareSafeApply`：基线快照 + 拒绝空规则集基线 + 作用域快照），
3. 应用候选规则集，
4. 从**数据面之外**做带外管理通道探测，
5. 探测失败即回滚，并保证“回滚未武装则绝不应用”。

管理面 API 天然想做的事情恰好是“下发”，因此最容易违反红线的地方不是 Agent，而是
API：只要 API 能拿到 `*linuxagent.NftPlane`，一句 `plane.ApplyPolicy(...)` 就能绕过
票、绕过探测、绕过回滚武装，而且代码看起来完全正常。

## 决策

1. **API 只认识 `platform.DataPlane`，不认识任何具体 Agent。**
   `management.Config.Planes` 的类型是 `DataPlaneProvider`，唯一方法是
   `DataPlane(Agent) (platform.DataPlane, error)`；`Applier` 由
   `newEngineFactory` 用 `platform.NewEngine` 构造，因此 `Applier.Apply` 的实际实现
   就是 `Engine.Apply`。
2. **静态检查兜底。** `internal/archtest` 有两道扫描：
   `TestManagementPlaneNeverNamesAnAgent` 禁止 `internal/management`（非测试文件）
   导入 `linuxagent`/`windowsagent`；`TestApplyPolicyIsCalledOnlyByTheEngine` 禁止
   `internal/platform`、`linuxagent`、`windowsagent` 之外的任何 `ApplyPolicy` 调用。
   这样即使有人“只是想省一层”，构建也会失败。
3. **回滚是编排器的一等公民，而不是异常处理。**
   `management/apply.go` 记录每个已确认的 `Applier`，任一 Agent 拒绝时按配置
   （`Config.AutoRollbackOnPartialApply`，默认开启）对已生效的 Agent 调用
   `Rollback`；失败则不伪装成功，而是 `423` + `state=partially_applied`。
4. **失败分类稳定：安全前提未满足是 423，不是 500。**
   “回滚没武装”“管理通道探测失败”“没有这一版的 dry-run 记录”都是可执行信息，
   必须让运维看到具体是哪一步，而不是一个“服务器内部错误”。
5. **凭证由 Engine 铸造，API 只传上下文。**
   API 把策略文档、目标 Agent、请求 id、审计回调传进 `Applier`；ticket 的 TTL 与
   签名由 Engine 负责，API 无从也不允许直接构造。

## 后果

- 管理面无法成为“第二条下发路径”：能力上就不存在（接口里没有该方法），而不是
  “约定不要用”。
- 下发链路可测试：`internal/management` 的测试用 `fakeApplier` 覆盖拒绝、舰队中途
  拒绝、部分生效三条分支，无需真实内核；真实链路仍由 `platform` 的测试覆盖
  （票被篡改、探测超时、回滚未武装都必须拒绝）。
- 代价：新增一种 Agent 时必须实现 `platform.DataPlane` 并在部署侧提供
  `DataPlaneProvider`，不能直接塞进 API 包——这是刻意保留的摩擦。

## 被拒绝的备选方案

| 方案 | 拒绝理由 |
| --- | --- |
| 让 API 直接持有具体 Agent 类型并调用 `ApplyPolicy` | 直接违反红线 1；票、探测、回滚武装全部失守，且没有任何并行保障 |
| 让 API 自己铸造 ticket 再交给 Engine | 凭证由被审计方自签，Engine 的 notarisation 就失去意义 |
| 下发做成“先 202 再轮询”的异步队列 | 阶段 0 的审计与流控尚未支撑跨请求状态机；同步 423/200 已经能让调用方拿到逐 Agent 结论。异步化可在不改变本 ADR 边界的前提下后续添加 |
| 在 API 里对失败“自动重试应用” | 重试一个刚被探测判定为不可达的规则集，等于用下一次尝试赌管理通道是否恢复；正确动作是回滚并交给人 |
