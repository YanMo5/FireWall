# CrossGuard Linux Agent：可回滚的安全下发

本文描述 Linux 数据面（nftables）的安全下发实现：强制六步协议、`SafetyTicket`
契约、状态机、错误码、回滚文件/定时器命名与幂等性、失效注入测试清单，以及权限、
兼容性、日志与性能要求。所有结论都能在 `internal/agent/linux`、`internal/platform`
的代码与测试中找到对应证据。

## 0. 评审结论

已实现且由测试固定：

- 六步顺序：`PrepareSafeApply`（步骤 1-3）→ `ApplyPolicy`（4）→ 探针（5）→
  `ConfirmApply`（6）。`TestSafeApplyCommandOrder` 断言命令序列，状态机拒绝越序调用。
- 步骤 3 早于步骤 4：`PrepareSafeApply` 是唯一会创建 timer 的入口，加载前还会再查一次
  `is-active`（`TestLoadRefusedWhenTimerStoppedBetweenArmAndApply`）。
- 步骤 6 晚于步骤 5：步骤 5 成功才把会话推进到 `probed`，否则 `ConfirmApply` 返回
  `linuxagent.confirm_before_probe`（`TestConfirmBeforeProbeIsRefused`）。
- 失败即保留回滚：`AbortApply` 从不 stop timer（`TestProbeFailureAbortsAndKeepsRollbackArmed`、
  `TestImmediateRestoreStartsRollbackService`）。
- 不出现 `flush ruleset`；候选脚本只 `destroy table inet cg`（`TestRenderNeverFlushesWholeRuleset`）。

本次评审修复的真实缺陷：

| 级别 | 缺陷 | 修复 |
| --- | --- | --- |
| P0 | `rollback.nft` 是 `nft list ruleset` 原始 dump。`nft -f` 对已存在的表报 `File exists`，定时器到点加载必然失败——"回滚"在最需要它时是空的 | 恢复文件改为**作用域原子恢复**：`destroy table inet cg` + 捕获到的 cg 表，仍是单个 nft 事务，绝不 `flush ruleset` |
| P0 | 恢复文件从未被验证可加载 | 新增步骤 2b `nft --check --file rollback.nft`；失败返回 `linuxagent.rollback_unloadable`，此时**什么都没装**（`TestPrepareRefusesUnloadableRollback`） |
| P0 | `ConfirmApply` 只校验 ticket ID，Agent 侧不校验探针，越序调用可以拆掉唯一的安全网 | 探针成功才 latch `probed`；`ConfirmApply` 校验状态与 ticket 绑定 |
| P1 | 重复 `PrepareSafeApply` 会覆盖 `candidate.nft`/`rollback.nft` 并再次 `systemd-run` 同一 unit 名 | 单飞锁 + 同指纹幂等复用；不同指纹返回 `linuxagent.pending_session` |
| P1 | 命令无超时，nft/systemctl 挂起会让协议停在"半准备"状态 | 每个外部命令 20s（`Options.CommandTimeout`），超时即失败且不加载 |
| P1 | 步骤 6 只发 `systemctl stop` 就宣称成功 | stop 后 `is-active` 复核，仍 active 返回 `linuxagent.disarm_unverified` |
| P1 | 漂移检测（13.3-5）实际上从未工作：指纹只写在候选文件的 `#` 注释里，而 `nft list ruleset` 不保留输入注释，`CheckDrift` 在真实主机上恒报"not managed"；fake runner 恰好伪造了那行注释，把差异盖住了 | 指纹改为写入**规则 `comment`**：`table inet cg` 内新增惰性 `chain cgmeta`（无 hook、无人 `jump`/`goto`），其唯一规则是 `return comment "cg:fingerprint=<fp>"`（`return` 而非 `counter`：回滚文件会原样内嵌该表，`counter packets N bytes M` 的输入语法不可依赖）；`ParseFingerprint` 同时接受文件头裸值与 listing 的带引号形式 |

## 1. 实际执行的命令序列（含超时与失败分支）

`NftPlane` 通过 `Runner` 执行，所有命令都带 `Options.CommandTimeout`（默认 20s）。

| 步骤 | 命令 | 失败分支（运行时影响） |
| --- | --- | --- |
| 1 | `nft --check --file /var/lib/crossguard/candidate.nft` | 拒绝：语法/内核不兼容。**未改运行时**，会话被丢弃 |
| 2 | `nft list ruleset` | 拒绝：读不到现状。未改运行时 |
| 2 | （空输出判定） | 拒绝并提示 fail-open：空基线无可恢复内容 |
| 2 | `nft list table inet cg` | 表不存在（首次安装）→ 恢复文件退化为仅 `destroy table inet cg`；其他错误 → `linuxagent.rollback_capture_failed` |
| 2 | 写 `rollback.nft` / `snapshot.ruleset.nft`（原子 rename） | 拒绝：写入失败。未改运行时 |
| 2b | `nft --check --file /var/lib/crossguard/rollback.nft` | 拒绝：`linuxagent.rollback_unloadable`。**未装 timer、未加载** |
| 3 | `systemd-run --unit=nft-rollback --on-active=5min /usr/sbin/nft --file /var/lib/crossguard/rollback.nft` | 若 unit 已存在且 active → `linuxagent.stale_timer` 并给出 `systemctl stop nft-rollback.timer`；否则普通错误 |
| 3 | `systemctl is-active nft-rollback.timer` | 非 `active` → `ErrRollbackNotArmed`（HTTP 423），未加载 |
| 4 | `systemctl is-active nft-rollback.timer`（加载前复核） | 非 `active` → 拒绝加载（定时器在步骤 3-4 之间被停） |
| 4 | `nft --file /var/lib/crossguard/candidate.nft` | `linuxagent.load_failed`；timer 仍在 → Engine 走 `AbortApply`，5 分钟后自动恢复 |
| 5 | Agent 内探针 + Engine 外部探针（后者是权威） | 失败/超时 → `ErrProbeFailed`，`AbortApply` **不拆 timer**，到点自动恢复 |
| 6 | `systemctl stop nft-rollback.timer`；`systemctl reset-failed nft-rollback.service`；`systemctl is-active nft-rollback.timer` | stop 失败 → `linuxagent.disarm_failed`；仍 active → `linuxagent.disarm_unverified`；Engine 返回 `ErrConfirmFailed`（策略已生效但会回滚，必须告警） |

超时语义：命令级超时让协议在任意一步"要么没变、要么 timer 仍在"，不会停在
"已捕获快照但没装 timer"的裸奔窗口（`TestPrepareCommandsAreBounded`）。

## 2. 票据契约

```go
// 平台侧（platform.Engine 铸造并公证，Agent 只消费）
type SafetyTicket struct {
    ID, Fingerprint, PolicyName string
    Version                     int
    Platform                    Target
    Evidence                    ArmEvidence
}

// Agent 返回的证据（字段即 ticket 载荷）
type ArmEvidence struct {
    Armed       bool
    Mechanism   string    // "systemd-run --unit=nft-rollback --on-active=5min ..."
    FireAt      TimeStamp // 定时器触发时刻
    RollbackRef string    // /var/lib/crossguard/rollback.nft
    TimerUnit   string    // nft-rollback.timer
    CandidateRef string   // /var/lib/crossguard/candidate.nft
    SnapshotRef  string   // /var/lib/crossguard/snapshot.ruleset.nft
}
```

Agent 侧另提供只读视图 `NftPlane.Session() (SessionTicket, bool)`，把
`armed`/`loaded`/`probed` 等状态、剩余武装时间、最近错误暴露给健康检查与运维。

**为什么 Agent 不自己铸造 SafetyTicket**：`platform.RequireArmedTicket` 校验的是
Engine 内部注册表，任何数据面都无法给自己签发"已武装"证明。Agent 只返回证据，
票据与串行化留在 Engine，这是"禁止直接 `ApplyPolicy`"红线（archtest 静态检查 +
运行时票据）的一部分。

## 3. 状态机

会话在 `PrepareSafeApply` 开始时发布到 `NftPlane.pending`，因此进度与失败对
`Session()`/健康检查可见，而不是只在结束时出现。

```
candidate-checked --(2b ok)--> snapshot-captured --(3 verified)--> armed
   armed --(4)--> loaded --(5 ok)--> probed --(6 verified)--> confirmed
      \             \                 \
       `-------------+-----------------+--> aborted（timer 保持武装）
      armed/loaded/probed/aborted --(Rollback)--> rolled-back
```

`session.advance` 只允许上图中的边，其余一律拒绝。因此：

- `loaded` 之前不能 `probed`（探针必须在新规则集生效之后）；
- `probed` 之前不能 `confirmed`（禁止拆网的唯一安全网）——返回
  `linuxagent.confirm_before_probe`；
- `aborted` 是"失败但安全"的终态之一，timer 仍在，`Rollback` 仍可执行。

## 4. 错误码

`RefusalCode(err)` 取稳定机器码；`platform.StatusOf` 对带 `Code()` 的拒绝统一映射 423
（安全前置条件未满足）。

| 代码 | 含义 | 运行时状态 |
| --- | --- | --- |
| `linuxagent.pending_session` | 另一个候选仍占用 timer | 旧 timer 仍武装，未加载新策略 |
| `linuxagent.rollback_unloadable` | 恢复文件无法被内核加载 | 未装 timer、未加载 |
| `linuxagent.rollback_capture_failed` | 捕获 `table inet cg` 失败（非"表不存在"） | 未装 timer、未加载 |
| `linuxagent.stale_timer` | 上次中断留下的 timer 仍武装 | 未加载，需人工 `systemctl stop nft-rollback.timer` |
| `linuxagent.not_armed` | timer 未验证为 active | 未加载 |
| `linuxagent.load_failed` | `nft --file candidate.nft` 失败 | timer 仍武装，到点自动恢复 |
| `linuxagent.confirm_before_probe` | 探针未成功就请求拆 timer | timer 仍武装 |
| `linuxagent.disarm_failed` | `systemctl stop` 失败 | timer 大概率仍在 |
| `linuxagent.disarm_unverified` | stop "成功"但 timer 仍 active | timer 仍在，恢复仍会发生 |

`ErrProbeFailed`、`ErrRollbackNotArmed` 等平台哨兵仍由 `errors.Is` 匹配，
`ErrConfirmFailed` 用双 `%w` 包裹，调用方既能判定阶段失败，也能取到 Agent 的具体码。


## 4.4 渲染的地址族与回环语义

- 策略语言只能表达 IPv4，所以每条规则都带 `meta nfproto ipv4`，且 input/output 链顶部
  有一条显式的 `meta nfproto ipv6 drop`：`inet` 表里没有地址族条件的规则会同时匹配
  IPv6，一个 v4 通配 allow 曾因此被静默放大到 v6。
- 回环不再隐式放行。此前 `iif lo accept` 排在所有规则之前，任何针对 127.0.0.1 的
  deny 都会失效，而语义模型看不到这个例外。需要本机回环流量的策略必须显式放行它。

## 4.4.1 防护档与暴破封禁（ADR-0006 S3）

渲染器接受一个**主机级防护档**（`management.Hardening` → `linuxagent.Hardening`），
由 `-local-agent` 部署在启动时接成 provider：每次 `writeCandidate` / `DryRun` 都按
"当下"的档渲染，因此运维改了开关，下一份候选与 L4 预检都会反映它。关闭的项**整条不出现**，
不是换成更弱的规则。

暴破封禁在 input 链顶部落成：

```nft
set cg_ban4 { type ipv4_addr; flags dynamic,timeout; timeout 3600s; size 65536 }
...
ip saddr @cg_ban4 drop comment "cg:bruteforce-ban"      # 在 established 捷径之前
tcp dport { 22 } ct state new \
  meter cg_bf { ip saddr limit rate over 6/minute burst 6 packets } \
  update @cg_ban4 { ip saddr } drop comment "cg:bruteforce-detect"
```

- 每源 meter，不是一个全局阈值：一个吵的源只能封自己；
- 命中即 `update` 进集合并立刻丢弃当前包；超时由内核执行，agent 不需要自己的定时器；
- 集合有 `size` 上限，不能靠伪造源地址把内核内存打满；
- 封禁只作用于 input；output 链不引用 `cg_ban4`，避免把本机地址误封。

同一 input 链还按防护档渲染：ICMP echo 限速、每源 UDP 新建限速、80/443 每源新建限速，
以及空 TCP 标志 / FIN+SYN 丢弃（`cg:null-flags`、`cg:bad-flags`）。这些都是"削弱"
而不是"消除"流量型攻击；SYN Cookies 与连接表上限属于内核参数基线，未接管。

候选脚本在步骤 1 渲染后**原文保存在会话里**，步骤 4 用它逐字节比对磁盘上的
`candidate.nft`，而不是重新渲染：防护档在 prepare 与 apply 之间被修改时，重新渲染会
产生"文件与期望不一致"的假拒绝，而真正被内核校验过的正是那份原文。

## 4.5 流量数据监控

监控由两个数据源合成，任何一个降级都不影响另一个：

| 数据源 | 读法 | 提供什么 | 不可用时 |
| --- | --- | --- | --- |
| 内核接口计数 | `/proc/net/dev`（只读，无需 root） | 每接口 rx/tx 字节、包、错误、丢包 | **整个采样失败**（绝不返回全零） |
| 规则命中计数 | `nft -j list table inet cg` | 每条规则的包数与字节数（按 `id=` 注释归属） | 规则视图为空，接口视图保留 |

- 速率由 agent 对**上一次采样**做差分得到；计数器回退（接口重置、规则集重载）时速率归零，
  不产生负值或尖峰。
- 渲染器给每条规则加 `counter`，这是「哪条规则真的命中过」唯一可信的来源；
  回滚文件在写入时会把这些数字（`counter packets N bytes M`）还原成裸 `counter`，
  因为数字形式只对打印它的 nft 版本可加载，而恢复历史命中数本身没有意义。
- 采样不改变运行时：只读 `/proc` 和 `nft list`。命令轨迹有 512 条上限，
  长时间轮询不会让 agent 自己的遥测内存无限增长。

对外两个入口：

- 本机：`serverfw monitor [-interval 2s] [-count N] [-json] [-proc /proc/net/dev]`；
- 管理面：`GET /api/v1/agents/{id}/traffic`（`agent:read`），未接线时 `503 not_configured`。
## 5. 命名规范与幂等性

```
/var/lib/crossguard/candidate.nft          # 步骤 4 加载的文件
/var/lib/crossguard/rollback.nft           # 定时器加载的恢复文件
/var/lib/crossguard/snapshot.ruleset.nft   # 变更前规则集审计副本
/var/lib/crossguard/*.nft.tmp              # 原子写临时文件（rename 后消失）
nft-rollback.timer / nft-rollback.service  # 瞬态 unit
```

固定名称是刻意的：runbook 里的 `nft --file rollback.nft` 与
`systemctl stop nft-rollback.timer` 必须永远成立。唯一性不靠文件名，而靠：

1. `prepareMu` 串行化 `PrepareSafeApply`；
2. 同指纹重复 prepare → 复用已武装会话（不重装 timer、不重写快照）；
   **不同指纹**也复用同一会话：只重写 candidate.nft，`rollback.nft` 冻结在
   会话开始前的状态（re-arm 也绝不重新抓取快照），否则「回滚」会把正在逃逸的
   候选规则集当成恢复基线；
3. 不同指纹 → `linuxagent.pending_session`，直到 `ConfirmApply`/`AbortApply`/`Rollback`；
4. 剩余武装时间 < `armDuration/10`（最少 30s）→ 先停旧 timer 再重新武装，避免"确认"与
   "自动回滚"赛跑；
5. 崩溃恢复：进程重启后 `pending` 为空但 timer 可能仍在。此时 `HealthCheck` 返回
   "armed but no session is tracked"，`PrepareSafeApply` 的 `systemd-run` 失败会转成
   `linuxagent.stale_timer`，两者都指向同一条人工处置路径，而不是静默覆盖。

`Rollback` 幂等：加载 `rollback.nft`（`destroy` + 重建，可重复执行）、停 timer、复核
`is-active`；重复调用只会重复同一最终状态。

## 6. G2 失效注入测试清单

| 注入的失效 | 测试 | 期望 |
| --- | --- | --- |
| 内核拒绝恢复文件 | `TestPrepareRefusesUnloadableRollback` | `rollback_unloadable`；无 `systemd-run`、无 `nft --file` |
| 步骤 6 早于步骤 5 | `TestConfirmBeforeProbeIsRefused` | `confirm_before_probe`；timer 未被动过 |
| 外部探针失败 | `TestConfirmAfterFailedProbeKeepsTimerArmed` | `ErrProbeFailed`；无 `systemctl stop`；会话 `aborted` |
| 重试重复 prepare | `TestPrepareIsIdempotentForSameCandidate` | 只有 1 次 `systemd-run`、1 次快照 |
| 并发下发不同策略 | `TestPrepareRefusesSecondCandidateWhileArmed` | `pending_session`；零命令 |
| 上次中断留下 timer | `TestStaleTimerIsDiagnosedNotOverwritten` | `stale_timer` + 处置命令；不加载 |
| stop 假成功 | `TestConfirmVerifiesDisarm` | `disarm_unverified`；会话停在 `probed` |
| 步骤 3-4 间 timer 被停 | `TestLoadRefusedWhenTimerStoppedBetweenArmAndApply` | `ErrRollbackNotArmed`；不加载 |
| 命令挂起 | `TestPrepareCommandsAreBounded` | 超时失败；无残留会话 |
| 空基线（全空规则集） | `TestPrepareRefusesEmptyLiveRuleset` | 拒绝并解释 fail-open；未装 timer |
| timer 未真正 active | `TestPrepareRequiresVerifiedArm` | `ErrRollbackNotArmed`；不加载 |
| 伪造 ticket | `TestApplyPolicyRefusesHandBuiltTicket` | `ErrApplyWithoutArm`；零命令 |
| 越序状态迁移 | `TestSessionStateMachineRefusesIllegalEdges` | 状态机拒绝 |
| 指纹只存在于文件注释（历史缺陷） | `TestFingerprintMarkerIsPersistedAsRuleComment` | 标记必须在规则 `comment` 中；标记链无 hook、无人跳转 |
| 规则集被外部替换 / 指纹丢失 | `TestCheckDriftReadsTheKernelPersistedMarker` | 报 `ruleset drift detected`；只在真实 listing 形态下判定 |


## 7. 数据面：conntrack、五元组、日志

- 有状态放行：`Render` 在 `p.Stateful` 时先发 `ct state established,related accept`，
  使已建立连接不因新规则集而被切断（这也是"步骤 5 之前管理通道通常仍通"的原因之一）。
- 五元组：`meta l4proto`、`ip saddr/daddr`、`<proto> dport`，规则按 `policy.SortedRules`
  顺序写入同一张 `table inet cg`，默认策略取自策略文档；`forward` 链恒为 drop。
- 漂移标记：`table inet cg` 里另有一条惰性链 `cgmeta`（无 `type/hook`，也没有任何
  `jump`/`goto` 指向它），唯一规则是 `return comment "cg:fingerprint=<fp>"`。它是指纹在
  内核中唯一可见的副本——文件头的 `# cg:fingerprint=` 注释在 `nft -f` 后就消失了——
  `CheckDrift` 正是靠它判断 live 规则集是否仍等于已确认版本。该链不参与任何包处理。
  标记规则用 `return` 而不是 `counter`：`rollback.nft` 内嵌了 `nft list table inet cg`
  的输出，必须能被再次加载，而 `counter packets N bytes M` 是"打印形态"，其输入语法
  不应作为回滚路径的前提。
- 分片后续包由 `ct state` 与 `meta l4proto` 表达式覆盖；L3 矩阵已把后续分片作为抽样点。
- 日志：`log prefix "CG policy=... version=... rule=... "` 写入内核日志，由 journald
  /syslog 采集；`NftPlane.Emit` 提供统一 JSON（`platform.LogEvent`）非阻塞通道，供
  auditd/rules.d 或 sidecar 落盘。两者共用同一 `rule_id`/`policy`/`version` 字段，
  便于把内核日志与管理面审计对齐。

## 8. 权限最小化

Agent 需要 `CAP_NET_ADMIN`（nft netlink）与 systemd 的 transient unit 权限，其余全部
收回。建议的 unit：

```ini
[Service]
Type=notify                     # 或 simple
User=root                       # nft 需要；若用 AmbientCapabilities 可改为专用用户
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict            # 只读根文件系统
ReadWritePaths=/var/lib/crossguard
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
```

注意：`systemd-run` 由 Agent 调用以创建瞬态 timer，因此 Agent 必须能与 systemd 私有
socket 通信（`ProtectSystem=strict` 下仍可）。若改为 root 以外的用户，需要额外的
polkit 规则允许 `org.freedesktop.systemd1.manage-units`；在拿到该规则之前保持 root +
能力收敛是更小风险的选择。seccomp 白名单用 `SystemCallFilter=@system-service` 起步，
再用 `strace -fc` 在目标发行版上收敛。

## 9. 兼容性

| 维度 | 要求 / 现状 |
| --- | --- |
| nftables | `destroy` 关键字需要 nft >= 0.9.6（候选与恢复文件都使用它）；`--check`/`-c` 需要同一版本的 `nft` 二进制与内核 uapi |
| 内核 | 需 `nf_tables`；`ct state` 需 `nf_conntrack`；容器内可能无 `CAP_NET_ADMIN`，需 host netns |
| systemd | `systemd-run --on-active` 需 systemd >= 219；容器内通常无 systemd → `-l4` 之外的 apply 会被拒（`ErrRollbackNotArmed`） |
| SELinux/AppArmor | systemd 瞬态 unit 会被 `init_t` 域约束；需要允许执行 `nft` 与写 `/var/lib/crossguard`；AppArmor 下需为 `/usr/sbin/nft` 放行 |
| 只读根 | 恢复文件必须落在可写目录（`ReadWritePaths`）；`/run` 亦可，但重启即丢失，故选 `/var/lib/crossguard`（0600） |
| Windows 运维机 | `NftPlane` 仅用于 Linux 目标；在 Windows 上运行 `-l4` 会因找不到 `nft` 失败，属预期，CI 仅在 Linux runner 执行 |

## 10. 性能指标

数据面的性能结论必须可复现，因此只采信可采集的计数器：

- 现有：`platform.Stats`（`rulesLoaded`、`lastReloadUtc`、包计数占位）经 `GetStats` 暴露。
- 待接入（阶段 3）：`nft list table inet cg` 的 per-rule `counter` → PPS/吞吐；
  `/proc/net/netfilter/nf_conntrack_count` → 并发连接；`conntrack -S` 的
  `insert_failed`/`new` → 新建连接率；`tc`/`pktgen` 打流测时延；`/proc/<pid>/status`
  与 `nft` 规则集大小估内存。
- 判据：规则数 100/1k/10k 三档，每档给出 PPS、吞吐、时延 p50/p99、并发与新建速率、
  RSS；跨版本对比必须固定内核与 nft 版本，否则数据不可比。

当前仓库**没有**性能基准脚本，这一点不应被解读为"性能已达标"。

## 11. 已知限制与后续

1. **漂移检测（P1，已修复，仍有边界）**：指纹现在写在规则 `comment`（`chain cgmeta`）里，
   `CheckDrift` 在真实 `nft list ruleset` 形态下可用（`TestCheckDriftReadsTheKernelPersistedMarker`）。
   边界有三条：
   1) 依赖 nft 回显规则注释（本仓库已要求 nft >= 0.9.6）；
   2) 检测是**拉取式**的，仓库内没有周期性巡检任务，也没有把 drift 事件写入审计日志（
   `GET /api/v1/agents/{id}/drift` 后面尚无调度器）；
   3) 指纹只能证明"这就是我们最后加载的那份脚本"，不能证明规格文件的期望值——后者由
   L3 矩阵与 `semantic.Fingerprint` 保证。
   升级边界：旧版本加载的规则集里没有内核可见的标记（当时只写文件注释），所以在升级后的
   首次 apply 之前 `CheckDrift` 会报 drift。这是期望行为（旧产物确实无法证明自己是哪一版），
   不要为了"升级期间不告警"改成"无标记即通过"——那正好恢复了本缺陷。
2. 进程/用户维度：`CompiledRule` 只有 `Process`，无 `User`；两侧数据面都未实现，因此
   L3 以 `semantics.platform_unsupported` 失败关闭。实装需要 cgroup v2 + eBPF（
   `BPF_CGROUP_INET_INGRESS/EGRESS`、`bpf_get_current_cgroup_id`、`bpf_get_current_uid_gid`）
   或 audit/netlink 关联，属独立里程碑。
3. 重启接管：进程重启后不会自动 adopt 仍武装的 timer，只能通过 `HealthCheck`/
   `stale_timer` 暴露。若要自动接管，需要持久化会话文件并校验 unit 的
   `ExecStart` 与文件校验和。
4. Windows 侧等价语义（WFP watchdog）已有实现，但两侧探针超时/回滚窗口需要统一配置项。

