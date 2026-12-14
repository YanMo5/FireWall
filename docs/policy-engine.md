# CrossGuard 策略引擎：统一模型与四层校验

本文描述策略模型、JSON Schema、L2 冲突检测、L3 跨平台差分预检与 L4 运行时
dry-run 的实现位置与契约。所有结论都能在代码与测试中找到对应证据。

## 1. 分层校验与失败处理

| 层 | 检查内容 | 实现位置 | 失败处理 |
| --- | --- | --- | --- |
| L1 语法 | JSON Schema（字段、枚举、CIDR/端口/协议/方向合法性）+ Go 侧范围与语义初筛 | `schemas/firewall-v1.schema.json`、`internal/policy/validate_schema.go` | **拒绝保存**（`code=schema.*`） |
| L2 静态语义 | 同优先级冲突、冗余规则、不可达规则、声明式管理通道可锁定性 | `internal/policy/validate_semantics.go`、`internal/policy/management.go` | **拒绝编译**（`semantics.priority_conflict` / `semantics.redundant_rule` / `semantics.unreachable_rule` / `semantics.management_lockout`） |
| L3 跨平台语义预检 | Linux(nft) / Windows(WFP) 目标模型上的允许-拒绝矩阵抽样比对；目标无法表达的选择器 | `internal/semantic/compare.go`、`internal/semantic/matrix.go`、`internal/compiler/compiler.go` | **阻止下发并报告差异**（`semantics.platform_unsupported` / 矩阵 diff） |
| L4 运行时 dry-run | 目标 Agent 上 `nft --check --file` 等价验证，不改变运行时 | `internal/agent/linux/check.go`（`NftPlane.DryRun`） | **阻止下发** |

单一入口：

```bash
serverfw validate  -f policy.json [-target linux|windows|all]   # L1+L2（+逐目标可表达性）
serverfw preflight -f policy.json [-sample=false] [-l4]         # L1 → L2 → L3 →（可选）L4
serverfw compile   -f policy.json -target linux -o artefact.json
serverfw apply     -f policy.json --dry-run                     # 只打印计划
```

`preflight` 的报告里 `layers` 只列出**真正跑过**的层：没有执行 `-l4` 时不会出现
`"L4"`，报告字段 `l4` 也不存在。这避免了"声明式通过"。

## 2. 策略模型与 Schema

- `apiVersion: firewall/v1`、`kind: Policy`，`spec.defaultAction` 只允许显式写
  `deny`（缺省不隐式放行）。
- 规则字段：`id`、`priority`、`direction`(inbound/outbound/both)、
  `action`(allow/deny)、`protocol`(tcp/udp/icmp/any)、`source`、`destination`
  （`any` / 裸 IPv4 / IPv4 CIDR，IPv6 明确拒绝）、`port`（`any` / 单端口 /
  `min-max`）、`log`。
- 扩展位：`process`（**两侧本版均拒绝**：Linux 渲染器无进程匹配，WFP 驱动的
  流键里也没有 ALE_APP_ID；接受会让规则被静默放宽到五元组）、
  `user`（保留的用户名/SID 维度，L1/L2 完整建模，两侧数据面均未实现，编译期
  以 `semantics.platform_unsupported` 拒绝，绝不静默放宽为"所有用户"）。

Schema 自身声明：`"$schema": "https://json-schema.org/draft/2020-12/schema"`，
根与 `$defs.rule` 都是 `additionalProperties: false`——拼错字段名报错而不是被
忽略。YAML 文件不能写 `$schema` **字段**（会被严格解码器拒绝），改为首行的
编辑器提示：

```yaml
# yaml-language-server: $schema=../schemas/firewall-v1.schema.json
```

### 2.1 服务器侧的两个模型扩展（ADR-0006）

**服务目录 `spec.services`**（S2）把"这台服务器暴露什么"写成服务，而不是五元组：

```json
{"name": "ssh", "priority": 100, "protocol": "tcp", "port": "22",
 "allowFrom": ["10.20.0.0/16"], "log": true}
```

编译期把它展开为**普通入向 allow 规则**：每个 `allowFrom` 生成一条，id 为
`svc-<name>`（多来源时追加 `-1`、`-2`）。因此：

- 目录条目参与 L2 冲突/冗余判定，也会被 L3 抽样；
- 目录条目计入 `SemanticFingerprint`（它就是规则），但 `CompiledPolicy.services`
  只是给人看的元数据，不参与指纹；
- 规则 id 命名空间 `svc-` 由目录占用：手写同 id 规则会得到 `schema.duplicate_rule_id`；
- `allowFrom` 必填，`"any"` 必须显式写出来，没有隐式公开。

**声明式管理通道 `spec.management`**（S1）声明操作员用来修复主机的通道：

```json
{"name": "ssh", "protocol": "tcp", "port": "22", "source": "10.20.0.0/16"}
```

L2 用与编译产物相同的首命中顺序模拟"从声明来源到声明端口"的单个报文；判定不是
allow（包括落到默认动作）就以 `semantics.management_lockout` 阻断。运行时还有第二道：
以 `-local-agent` 运行时，管理面知道自己监听的端口，若候选策略没有任何入向 allow
覆盖该端口（或更早有一条无条件 deny），`apply` 在改动任何主机之前返回
`423 management.lockout_risk`。静态与运行时两半互补：前者不需要主机，后者不需要
作者声明。

示例：`examples/edge-web.json`（机器消费）与 `examples/edge-web.yaml`
（人读镜像）、`examples/linux-baseline.json`（CI 冒烟）、
`examples/server-web.json`（服务目录 + 管理通道 + 最小出向，CI 门禁）。

`internal/policy/schema_test.go` 校验：Schema 枚举与 Go 常量一致、端口正则
可用、示例可通过 L1/L2、YAML 与 JSON 的规则 id 一致。

## 3. L2 冲突检测（优先级 + 重叠判定）

判定只依赖"规则匹配集合"，与平台无关：

```
for i in rules ordered by (priority, declaration):
    for j > i with same priority:
        if overlaps(rule_i, rule_j) and action_i != action_j:  -> priority_conflict
    for j > i:
        if covers(rule_j, rule_i) and action_j != deny:        -> redundant_rule (i 不可达)
```

- `overlaps(a,b)`：方向/协议/端口区间/源/目的前缀**两两相交**；进程与用户是
  可空维度，两侧都非空且不相等时视为不相交（"a 的进程 == b 的进程"才算同一
  类流量）。
- `covers(a,b)`：a 的方向/协议相同、端口区间包含、前缀包含（`Prefix.Contains`），
  且 a 的进程/用户选择器为空或等于 b 的（空 = 通配，能覆盖更窄的 b）。
- 同优先级 + 重叠 + 动作不同 → 冲突：nftables 取第一条，WFP 在同权重下 block
  胜过 permit，两侧必然不同，只能拒绝编译。
- 先窄后宽同名动作 → 合法；先宽后窄（后来的被完全覆盖且动作不是 deny）→ 冗余。

实现：`internal/policy/validate_semantics.go`（`overlaps`、`covers`、
`validateSemantics`），排序由 `policy.SortedRules` 统一负责，保证两个目标
看到的顺序一致。

## 4. L3 跨平台语义预检

L3 **不是**运行时对比：它不接触任何主机，而是把同一份策略分别交给 Linux 编译
器与 WFP 编译器，再由两个独立的平台模型对同一批合成数据包给出判定，机械比对。

### 4.1 共享 fixture（与语言/平台无关的 JSON）

`internal/semantic/testdata/semantic_contract.json`：

```
fixtureVersion, description
cases[]        : 必须两侧判定一致（含 hand-written packets 的 expect）
rejectedCases[]: 必须被目标编译器拒绝，并带上期望的错误码
knownDivergences[]: 仅用于逐条声明的、有说明的手写 packet（矩阵 diff 不可豁免）
```

```go
type Fixture struct { FixtureVersion, Description string; Cases []Case; RejectedCases []RejectedCase; KnownDivergences []KnownDivergence }
type Case struct { ID, Rationale string; Policy policy.Policy; Packets []CasePacket }
type CasePacket struct { Packet; Expect Expect } // Expect{Action, RuleID}
type RejectedCase struct { ID, Rationale, Target string; Policy policy.Policy; ExpectCodes []policy.Code }
type Packet struct { ID, Direction, Protocol, Src, Dst string; Dport int; State, Fragment, Process string }
type Verdict struct { Action, RuleID string }
```

覆盖维度：CIDR 边界重叠、端口区间端点、协议通配（icmp + any）、方向组合、
状态检测建连/拆除时序、分片处理。当前用例：`default-deny-allowlist`、
`specific-allow-then-broad-deny`、`icmp-and-udp-separation`、
`cidr-boundary-overlap`、`port-range-endpoints`、`state-timing-reconnect`、
`fragmented-subsequent-fail-closed`；拒绝用例：`equal-priority-conflict`、
`ipv6-unsupported`、`process-rule-unimplemented`（两侧）、`user-rule-unimplemented`。

L2 的 `semantics.redundant_rule`（被前序同动作规则完全覆盖的死规则）是
**告警而不是阻断**：它不改变任何报文的判定，`GateReport.warnings` 会列出它，
但不会拒绝发布。`semantics.unreachable_rule`（被前序规则覆盖、永远不可能生效的
allow）仍然是阻断项，因为它意味着作者以为放行了、实际没有。

三个代表性用例（节选自 fixture）：

1. `cidr-boundary-overlap`：`203.0.113.0/25` 与 `203.0.113.128/25` 必须正好在
   `.127/.128` 处切开；`.128` 不能命中"下半段"规则，`.127` 不能命中"上半段"。
2. `port-range-endpoints`：`8000-8080` 含两端点，7999/8081 必须拒绝；同号 UDP
   不能被 TCP 规则命中。
3. `fragmented-subsequent-fail-closed`：首片带 L4 头可被端口规则命中；后续片
   没有 L4 头，端口条件视为不满足（fail-closed）；已建立连接仍由状态捷径放行。

### 4.2 抽样矩阵（差分预检的输入/输出）

```go
type MatrixPoint struct { ID, Why string; Packet Packet }
type MatrixDiff  struct { CaseID, PointID, Why string; Linux, Windows Verdict }
type MatrixReport struct { Cases, Points int; Diffs []MatrixDiff; Failures []string }
func (r MatrixReport) OK() bool
```

抽样点由策略自身推导（`GenerateMatrix`，确定性、可复现）：

- 全局探针：`0.0.0.0` / `255.255.255.255` / `127.0.0.1` / `192.0.2.1`
  × 双向 × 端口 0/65535 —— 证明两侧的默认动作一致。
- 每条规则：源/目的前缀的**首地址、末地址、与紧邻越界地址**。
- 端口区间：`min-1, min, max, max+1`（越界自动裁剪）。
- 协议展开：`any` → tcp/udp/icmp；方向展开：`both` → inbound/outbound。
- 状态：`new` 与 `established`。
- 分片：对带端口条件的规则追加 `fragment: subsequent` 点。

比对算法（`Fixture.Matrix`）：

1. 每个合法 case 分别 `Compile(linux)` 与 `Compile(windows)`；任一编译失败即
   记为 `Failures`（策略在目标上不可表达）。
2. 两侧 `SemanticFingerprint` 不一致也记 `Failures`——指纹只含行为，不一致说明
   产物语义已分叉，继续抽样只会产生噪声。
3. 对每个抽样点调用两侧 `Evaluator.Evaluate`，`Verdict{Action, RuleID}` 不同即
   记一条 `MatrixDiff`（包含 linux/windows 两侧判定，便于定位）。
4. `OK()` 为 false 时上游必须阻止下发；**矩阵 diff 不接受 `knownDivergences`
   豁免**（该列表只作用于 fixture 中逐条声明的 packet）。

CI：`go test -run Matrix ./internal/semantic/` + `serverfw preflight` 两个
示例策略；任一侧语义漂移即构建失败。

## 5. L4 运行时 dry-run

`internal/agent/linux/check.go`：

```go
const L4DryRunMechanism = "nft --check --file <temp candidate>"
type DryRunReport struct { Mechanism, PolicyName string; Version int; Fingerprint, ScriptChecksum string; Steps []string; RuntimeUnchanged bool }
func (n *NftPlane) DryRun(ctx context.Context, p platform.CompiledPolicy) (DryRunReport, error)
```

与 `PrepareSafeApply` 的区别（由测试 `TestDryRunIsCheckOnly` 钉住）：

- 只在 `os.MkdirTemp` 的临时目录里写 candidate，随后 `nft --check --file`；
- 不 `nft list ruleset`（不读运行时）、不 `systemd-run`（不装定时器）、
  不设置 `pending` 会话；
- `steps` 必须恰好一条 `nft --check --file ...`；
- candidate 文件在返回前删除，避免后续误加载 dry-run 产物；
- `nft --check` 非零退出 = 拒绝下发，而不是警告。

L4 是"预检"，不是"下发"。真正改变运行时的六步协议（含定时回滚、外部探针、状态机、
错误码与失效注入清单）见 [`docs/linux-agent.md`](linux-agent.md)。

## 6. 禁止事项如何被守住

- **L3 不退化为运行时对比**：`internal/semantic` 不 import 任何 agent 包；
  `internal/archtest` 约束分层，矩阵测试完全不接触主机。
- **不用 if-else 硬编码平台特例**：平台差异只允许出现在编译器（能否表达）与
  平台模型中（真实匹配顺序），且必须被 fixture + 矩阵覆盖；`compiler` 中唯一的
  分支是"该目标没有该维度 → 拒绝"，而不是"该目标按另一种语义编译"。
- **不静默放宽**：`process`/`user` 在目标不可表达时返回
  `semantics.platform_unsupported`（HTTP 422），拒绝而不是丢弃选择器。

