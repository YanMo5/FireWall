================================================================================
                企业级跨平台主机防火墙项目书（完整版）
================================================================================
文档版本：v2.0
项目代号：CrossGuard
适用对象：研发工程师、测试工程师、架构师、DevOps、安全工程师、内核工程师
首版目标：交付可部署、可管理、可审计、失效行为可预期的 Linux/Windows 主机防火墙
          企业级 MVP
修订说明：本版在原 v1.0 基础上保留架构分层与策略模型抽象，主要修正三点——
          1) Windows WFP 驱动从"阶段 3 增强项"前置为阶段 0 并行的独立工作流；
          2) Linux 侧"定时回滚 + 管理通道自验证"升格为 ApplyPolicy 的硬性前置条件；
          3) 增加跨平台策略语义契约测试与失效模式验收清单，fail-closed 由测试证据
             而非配置声明来证明。
================================================================================


1. 项目背景与目标
--------------------------------------------------------------------------------
1.1 背景
企业混合操作系统环境中，Linux 与 Windows 主机安全策略分散，缺乏统一策略模型、
统一审计与集中管理能力。本项目以统一策略引擎为核心，通过平台抽象层适配 Linux
nftables/eBPF 与 Windows WFP，实现策略统一下发、状态检测、日志审计和集中管理。

1.2 首版目标
1) 一套策略模型同时适配 Linux 和 Windows，编译后语义可验证一致。
2) 支持五元组包过滤、默认拒绝、状态检测。
3) 支持进程/用户维度控制（**模型与校验已就绪，本版两个数据面都还未实现，编译器
   因此在 L3 明确拒绝带 process/user 的策略，而不是静默放宽**）。
4) 管理面支持 HTTPS、RBAC、审计、策略版本与回滚。
5) 日志统一 JSON 格式，支持本地留存和 Syslog/SIEM 外送。
6) 完成双平台 PoC 与 MVP 交付，失效模式逐项验收。
7) 建立可测试、可运维、可签名的发布体系，SBOM 与制品签名纳入发布门禁。

1.3 非目标
首版不做：高性能边界网关、NGFW 全量功能、IPS 全量规则、DDoS 清洗、
大规模 VPN 网关、多租户计费。
Windows 正式数据面为 WFP callout 驱动；WinDivert 仅用于策略编译与日志链路的
PoC 验证，正式版不长期依赖。


2. 术语与缩写
--------------------------------------------------------------------------------
DataPlane        平台数据面抽象接口
Policy Engine    统一策略引擎
Compiler         策略编译器，将统一策略编译为平台规则
WFP              Windows Filtering Platform
nftables         Linux 包过滤框架
conntrack        Linux 连接跟踪
ETW              Windows 事件跟踪
HLK              Windows Hardware Lab Kit（微软硬件认证测试套件）
WHCP             Windows Hardware Compatibility Program（微软签名认证程序）
RBAC             基于角色的访问控制
SBOM             软件物料清单
SIEM             安全信息与事件管理系统
MVP              最小可行产品


3. 总体架构
--------------------------------------------------------------------------------
+------------------------------------------------------------------+
|  管理控制台 Web / CLI / REST API                                  |
+------------------------------------------------------------------+
|  管理面：认证、RBAC、审计、策略管理、日志检索                      |
+------------------------------------------------------------------+
|  统一策略引擎：策略模型、冲突检测、版本化、回滚                     |
|  + 编译前语义差分校验（跨平台目标一致性预检）                       |
+------------------------------------------------------------------+
|  策略编译器：统一策略 -> Linux nftables / WFP 规则                 |
+------------------------------------------------------------------+
|  平台抽象层 DataPlane Interface                                    |
+--------------------------+---------------------------------------+
|  Linux Agent             |  Windows Agent                        |
|  nftables + conntrack    |  WFP callout 驱动（正式）              |
|  auditd/syslog/journald  |  ETW + Windows Event Log              |
|  定时回滚 + 管理通道     |  驱动侧 Rundown Protection            |
|  自验证                  |  防 completionContext 悬空            |
+--------------------------+---------------------------------------+
|  日志审计：统一 JSON -> 本地留存 / Syslog / SIEM                   |
+------------------------------------------------------------------+

3.1 分层职责（关键修订）
管理面：用户认证、权限、策略编辑、审计查询、日志检索、集中管理。
策略引擎：在原有"优先级、冲突检测、版本化、回滚"基础上，增加 dry-run 语义差分
          预检——在将统一策略编译为目标平台规则之前，先对同一策略在两个平台
          目标模型上做可达性/允许-拒绝矩阵抽样比对，若发现语义分歧则阻止下发
          并报告差异项。
策略编译器：把统一策略编译成平台规则，保证语义一致；编译产物附带平台语义指纹。
平台抽象层：定义统一接口，隔离 Linux/Windows 差异；除原有 ApplyPolicy/Rollback
          外，增加 ValidateRollbackArmability 与 ProbeManagementReachability，
          使"回滚已武装"和"管理通道从候选规则集可达"成为可编程验证的条件。
数据面 Agent：执行规则、采集统计、输出日志、健康检查。Linux 侧必须实现候选规则
          加载前先武装定时回滚；Windows 侧必须在 WFP 驱动中处理
          completionContext 的 Rundown Protection 同步。
日志审计：统一 JSON 日志，本地留存 + 外送 Syslog/SIEM。


4. 技术选型
--------------------------------------------------------------------------------
模块            推荐技术                        修订说明
控制面/管理面   Go 优先，Rust 可选              开发效率高；Rust 内存安全更强
策略模型        YAML/JSON + JSON Schema         增加语义契约测试 fixture
Linux 数据面    nftables 首版；eBPF/XDP 进阶    必须配合定时回滚机制
Windows 数据面  WFP callout 驱动（正式）         WinDivert 仅 PoC；HLK 认证独立排期
日志            JSON + Syslog/SIEM              增加日志完整性哈希链选项
管理协议        HTTPS / SSH / Syslog            管理面强制 TLS 1.3+
前端            TypeScript                      与后端 API 隔离
数据库          PostgreSQL（集中）/ SQLite（单机） 规模大时引入消息队列
测试            Go test / pytest / Scapy /      增加双平台差分测试与契约测试 fixture
                tcpreplay
供应链          Sigstore/cosign + SBOM +        2026 年制品签名与来源证明已是基线要求
                依赖锁定

原则：不可信网络数据路径避免内存不安全语言；C/C++ 仅用于必要的 Windows 内核
驱动或极端性能路径，并必须配套模糊测试、静态分析和签名认证。


5. 模块划分与开发任务
--------------------------------------------------------------------------------
5.1 模块清单
模块                  职责                              主要语言      修订
policy-model          统一策略模型、Schema、校验        Go/Rust       不变
policy-engine         优先级、冲突检测、版本、回滚       Go/Rust       增加 L3 语义差分预检
policy-compiler       编译为 nftables/WFP 规则           Go/Rust       输出附带平台语义指纹
platform-interface    DataPlane 抽象接口                 Go/Rust       增加 rollback-armable /
                                                                     mgmt-reachability 探针
linux-agent           nftables/conntrack 执行、日志采集  Go + nftables P0：定时回滚 +
                                                                     管理通道自验证
windows-agent         WFP/ETW 执行、日志                 Go/C++/Rust   P0：Rundown Protection
                                                                     + flowDeleteFn 同步
windows-driver        WFP callout 驱动                   C/C++（WDK）  独立工作流，阶段 0 并行启动
management-api        REST API、认证、RBAC、审计         Go            不变
management-ui         Web 控制台                         TypeScript    不变
log-audit             统一日志、外送、防篡改             Go            增加完整性哈希链（可选）
installer-updater     安装包、签名、升级、回滚           Go/Shell/PS   HLK 签名与 MSI 打包纳入门禁
test-suite            单元、集成、性能、模糊测试         多语言        增加跨平台差分测试 +
                                                                     失效模式注入

5.2 Sprint 调整
原 Sprint 1-6 顺序保留，另增一条并行轨道：

Sprint 0（与 Sprint 1 并行启动）：Windows WFP 驱动预研
- 目标：在阶段 0 结束前，产出一个可加载的最小 WFP callout，通过 HLK 预检测试
  列表中的核心 API-usage 与 stress 用例。
- 出口条件：最小 callout 在目标 Windows Server 版本上稳定运行，不触发 Driver
  Verifier 致命错误，并完成 FwpsPendOperation0/FwpsCompleteOperation0 路径的
  flowDeleteFn + Rundown Protection 同步原型。
- 依据：HLK 完整认证的工程周期远不止"提交审核的几天"。实际流程包括自建测试环境、
  运行数百项测试、处理测试实验室自身导致的失败、修复 INF 打包问题，以及可能的
  多次 resubmit。将驱动开发留到阶段 3 才开始，会使首个可签名的 Windows 正式版本
  严重滞后。

Sprint 1：策略模型与抽象层
- 定义 Policy YAML Schema。
- 实现策略校验、默认拒绝、优先级。
- 定义 DataPlane 接口（含 PrepareSafeApply/ConfirmApply/AbortApply）。
- 输出架构评审。

Sprint 2：Linux Agent PoC
- nftables 规则下发（含定时回滚武装）。
- conntrack 状态检测。
- 五元组允许/拒绝。
- 统一日志输出。

Sprint 3：Windows Agent PoC
- WinDivert 或 WFP 最小验证。
- 同一策略下发。
- 日志格式对齐。
- 双平台行为对比测试。

Sprint 4：策略引擎与管理 API
- 冲突检测、版本化、回滚。
- L3 跨平台语义差分预检。
- REST API、认证、RBAC。
- 审计日志。

Sprint 5：受控 MVP 集成
- 管理 UI 基础页。
- 日志外送 Syslog。
- 安装包与签名。
- 端到端测试 + 失效模式注入测试。
- G1-G4 门禁验收。

Sprint 6：企业级增强
- 集中管理、灰度下发。
- 基础限速。
- WFP 正式驱动 HLK 提交与签名。
- 性能基线测试。


6. 统一策略模型
--------------------------------------------------------------------------------
6.1 策略示例
apiVersion: firewall/v1
kind: Policy
metadata:
  name: server-baseline
  version: 3
spec:
  defaultAction: deny
  rules:
    - id: allow-ssh-admin
      priority: 100
      direction: inbound
      action: allow
      protocol: tcp
      source: 10.10.0.0/16
      destination: any
      port: "22"
      log: true
    - id: allow-dns
      priority: 200
      direction: outbound
      action: allow
      protocol: udp
      destination: any
      port: "53"
      log: false

6.2 策略引擎要求
- 默认拒绝。
- 规则优先级与冲突检测。
- 策略版本化、灰度下发、一键回滚。
- 审计留痕。
- 规则命中统计。
- 平台无关语义，编译后行为一致（由 L3 语义预检与 CI 契约测试证明）。

6.3 策略校验层级
层级              校验内容                                    失败处理
L1 语法           JSON Schema、CIDR/端口/协议合法性           拒绝保存
L2 静态语义       冲突检测、冗余规则、不可达规则              拒绝编译
L3 跨平台语义预检 同一策略在 Linux/WFP 目标模型上的            阻止下发，报告差异
                  允许-拒绝矩阵抽样比对
L4 运行时 dry-run 目标 Agent 上以 nft --check 等价方式验证     阻止下发
                  可加载性，不改变运行时

L3 是本版新增的关键层级。防火墙策略的跨平台等价性并非天然成立：不同系统的规则
匹配语义、顺序敏感性和表达力本身存在差异。必须在编译阶段用共享语义契约主动
检测分歧，而不是等到运行时才发现两个平台行为不一致。


7. 平台抽象接口
--------------------------------------------------------------------------------
type DataPlane interface {
    ApplyPolicy(policy CompiledPolicy) error
    GetStats() (Stats, error)
    StreamLogs(ctx context.Context) (<-chan LogEvent, error)
    HealthCheck() error
    Rollback(version string) error

    // 新增：在 ApplyPolicy 之前调用，确认回滚已武装且管理通道可达
    PrepareSafeApply(ctx context.Context, policy CompiledPolicy) (ArmEvidence, error)
    ConfirmApply(ctx context.Context, ticket SafetyTicket) error
    AbortApply(ctx context.Context, ticket SafetyTicket, cause error) error
}

PrepareSafeApply 的语义：Linux 侧武装定时回滚（见第 10 节），Windows 侧验证驱动
处于可安全切换状态；ConfirmApply 仅在管理通道从新规则集可达后被调用，取消回滚
武装。没有这一步，ApplyPolicy 不得直接调用。

PrepareSafeApply 返回 ArmEvidence（armed、mechanism、fireAt、rollbackRef、
timerUnit、candidateRef、snapshotRef），由 platform.Engine 用它铸造并公证
SafetyTicket。Agent 不自行铸造票据：否则任一数据面都能给自己签发"已武装"证明，
串行化与"禁止直接 ApplyPolicy"的红线就失效了。

7.1 编译产物
{
  "policyName": "server-baseline",
  "version": 3,
  "platform": "linux",
  "rules": [
    {"id":"allow-ssh-admin","action":"accept","proto":"tcp",
     "saddr":"10.10.0.0/16","dport":22}
  ],
  "defaultAction": "drop",
  "semanticFingerprint": "sha256:..."
}

7.2 平台实现
Linux：nftables 规则集 + conntrack。
Windows：WFP filter 或 WinDivert PoC 规则。
统一日志事件格式。


8. 管理面 API 设计
--------------------------------------------------------------------------------
8.1 认证与权限
- HTTPS + TLS 1.3+。
- 强认证，支持 MFA 预留。
- RBAC：管理员、审计员、只读用户。
- 管理面默认关闭非必要端口。
- 防 CSRF、SSRF、命令注入、反序列化。

8.2 核心 API
方法   路径                              说明
POST   /api/v1/auth/login                登录
GET    /api/v1/policies                  策略列表
POST   /api/v1/policies                  创建策略
PUT    /api/v1/policies/{id}             更新策略
POST   /api/v1/policies/{id}/validate    校验（L1-L3）
POST   /api/v1/policies/{id}/dry-run     目标 Agent 预检（L4）
POST   /api/v1/policies/{id}/apply       下发（内部走 PrepareSafeApply 流程）
POST   /api/v1/policies/{id}/rollback    回滚
GET    /api/v1/agents                    Agent 列表
GET    /api/v1/agents/{id}/stats         统计
GET    /api/v1/agents/{id}/drift         规则漂移检测
GET    /api/v1/logs                      日志查询
GET    /api/v1/audit                     审计日志

8.3 错误码规范
400 参数错误
401 未认证
403 无权限
409 策略冲突
422 校验失败
423 安全下发条件未满足（回滚未武装 / 管理通道不可达）
500 内部错误


9. 数据模型
--------------------------------------------------------------------------------
9.1 核心表
users            id, username, password_hash, role, mfa_enabled, created_at
policies         id, name, version, status, yaml, created_by, created_at
policy_versions  id, policy_id, version, yaml, checksum, semantic_fingerprint, created_at
agents           id, hostname, os, version, status, last_seen, applied_version,
                 ruleset_fingerprint
agent_policy     agent_id, policy_id, version, applied_at, status
logs             id, agent_id, timestamp, action, proto, src, dst, rule_id
audit_logs       id, user_id, action, resource, detail, timestamp

9.2 日志格式
{
  "timestamp": "2026-01-01T12:00:00Z",
  "agent_id": "linux-01",
  "policy": "server-baseline",
  "version": 3,
  "rule_id": "allow-ssh-admin",
  "action": "allow",
  "direction": "inbound",
  "proto": "tcp",
  "src": "10.10.1.5",
  "dst": "10.10.2.10",
  "sport": 52344,
  "dport": 22,
  "process": "sshd",
  "user": "root"
}


10. Linux Agent 安全下发规范（P0）
--------------------------------------------------------------------------------
10.1 为什么"原子生效"不够
nft --file 本身是单事务：内核在旁边构建新规则集并一步交换，失败则什么都不改变。
但这不解决管理通道自锁问题：一个合法的候选规则集如果遗漏了允许管理员自身会话的
规则，它在加载成功的瞬间就会切断用于撤销它的连接。原子性保证的是"要么全换、
要么不变"，不保证"换完之后还能回来"。

10.2 强制流程
1. nft --check --file candidate.nft     -> 语法与内核兼容性预检，不改变运行时
2. nft list ruleset                      -> 捕获当前状态；同时拒绝"空规则集基线"
   nft list table inet cg                 -> 捕获本 Agent 拥有的表（作用域快照）
   rollback.nft = destroy table inet cg + 作用域快照（单事务）
2b. nft --check --file rollback.nft      -> 证明恢复文件本身可被内核加载
3. systemd-run --unit=nft-rollback \
     --on-active=5min \
     /usr/sbin/nft --file rollback.nft  -> 武装定时回滚（随后 systemctl is-active 验证）
4. nft --file candidate.nft             -> 原子加载候选规则集（加载前再验证 timer 仍 active）
5. 管理通道探针（从 Agent 外部发起）     -> 确认新规则集下管理可达
6. systemctl stop nft-rollback.timer    -> 探针成功后取消回滚，并 is-active 验证已解除

步骤 2 为什么不直接把 `nft list ruleset` 的输出写成 rollback.nft：`nft -f` 对已存在的
表会报 "File exists"，因此用整份 dump 做"回滚"在真实主机上根本加载不进去，定时器
会在最需要它的时刻什么也不做。恢复文件因此是"作用域原子恢复"：destroy table inet cg
（非严格删除）后紧接着重建捕获到的 cg 表，整份文件是一个 nft 事务；其他表不受影响，
也绝不使用 `flush ruleset`。

如果步骤 5 失败或超时，定时器在 5 分钟后自动恢复 rollback.nft，无需管理员操作。
步骤 3 必须在步骤 4 之前执行；步骤 6 必须在步骤 5 成功之后执行。这是企业级 MVP
的硬性约束，不是建议。代码层面由 linuxagent 的状态机（candidate-checked ->
snapshot-captured -> armed -> loaded -> probed -> confirmed/aborted）拒绝任何越序调用，
探针未成功时 ConfirmApply 返回 linuxagent.confirm_before_probe，而不是等运维自觉。

规则变更必须来自串口控制台、带外管理接口，或不经过正在被修改的防火墙的会话；
在这些都不存在时，定时回滚是唯一的安全网。

10.3 其他实现要求
- 进程/用户维度：结合 cgroup、audit、netlink 或 eBPF 预留。
- 日志：auditd、syslog、journald 采集。
- 权限最小化：capabilities、seccomp、只读根文件系统。
- 兼容性：内核版本、nftables 版本、SELinux/AppArmor、容器环境。
- 性能指标：PPS、吞吐、并发连接、新建连接率、时延、内存。

10.4 实现与证据
命令序列、状态机、错误码、回滚文件/定时器命名、幂等性、失效注入测试与已知限制，
见 docs/linux-agent.md；代码位于 internal/linuxagent（state.go 状态机、prepare.go 步骤
1-3、ops.go 步骤 4-6 与健康检查），平台侧票据与探针见 internal/platform。


11. Windows Agent 实现要求
--------------------------------------------------------------------------------
11.1 独立工作流时间线与出口条件
时间点           里程碑                 出口条件
阶段 0 第 1-4 周 最小 WFP callout 可加载 在目标 Windows Server 上加载，
                                         Driver Verifier 无致命错误
阶段 0 第 5-8 周 同步原语原型           FwpsPendOperation0/FwpsCompleteOperation0
                                         + flowDeleteFn + Rundown Protection
                                         通过失效注入测试
阶段 1 结束      HLK 预检通过           目标测试列表的核心 API-usage /
                                         stress / fuzz 用例通过
阶段 2 结束      HLK 提交就绪           INF 正确限定支持范围，测试证据包完整
阶段 3 前期      微软签名取得           WHCP release-sign 完成

HLK 不是"提交后等几天"的流程。它要求自建 HLK controller + 目标客户端环境，运行
数百项测试，处理大量由测试实验室而非驱动本身引起的失败，并可能经历多轮 resubmit。
如果阶段 0 不启动这条工作流，阶段 3 的"WFP 正式驱动"在时间线上不可能成立。

11.2 驱动最低工程要求
- 所有 FwpsPendOperation0 的完成路径必须与 FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN
  协同，使用 Rundown Protection 阻止在 flow 已拆除后调用 FwpsCompleteOperation0。
- 不得在 DISPATCH_LEVEL 执行可能引发页错误的用户模式通信路径；必要的工作项降级
  到 PASSIVE_LEVEL worker thread。
- INF 必须显式限定支持的操作系统版本范围，不得因省略 section 而声称支持所有
  Windows 版本。
- 驱动不得依赖 WinDivert；WinDivert 仅在 PoC 中用于验证策略编译产物和日志链路。

11.3 其他要求
- 日志：ETW、Windows 事件日志。
- 进程维度：进程路径、用户、签名校验。
- 安装升级：MSI/MSIX、服务、回滚、崩溃保护。
- 防篡改：驱动与配置文件完整性校验。


12. 安全设计要求
--------------------------------------------------------------------------------
12.1 防火墙自身安全
- 管理面独立管理网/VLAN，默认关闭。
- 强认证 + MFA，RBAC 最小权限。
- 管理 API 全 TLS，防注入、CSRF、SSRF、反序列化。
- 数据面进程降权。
- 配置签名、升级包签名、防回滚。
- 审计日志防篡改，外送 SIEM。

12.2 管理面自锁防护作为安全属性
防火墙自身的管理可达性不是运维便利问题，而是安全属性的一部分。一个合法的策略
变更导致管理员无法管理主机，等价于可用性失效；如果此时规则是错误开放状态，则
同时构成安全失效。PrepareSafeApply / ConfirmApply 的设计目标是将这一属性从
"操作纪律"转为"代码强制"。

12.3 fail-closed 的实现诚实性
NIST SC-7(18) 要求边界保护设备在运行故障时默认进入安全状态——阻断全部流量，而非
放行全部流量。但"fail-closed"不能只是一个配置项：Linux nftables 的
nft flush ruleset 会留下空规则集，等同于无过滤的 fail-open 状态；Windows 驱动
蓝屏后重启可能遗留或清空过滤器。fail-closed 必须通过失效注入测试证明，而不是
声明。测试方法：在维护窗口内模拟数据面进程崩溃，验证流量停止而非被放行，并留存
证据。

12.4 网络防护
- 默认拒绝，显式放行。
- 防 IP 欺骗、分片攻击、SYN Flood、连接表耗尽、慢速攻击。
- 连接数配额、每源 IP 限流。
- 明确 fail-open/fail-closed，安全场景默认 fail-closed。

12.5 供应链
- 依赖锁定、SBOM、漏洞扫描。
- 安装包和驱动签名。
- 安全更新通道与回滚。


13. 测试与验收
--------------------------------------------------------------------------------
13.1 测试类型
单元测试：策略解析、校验、冲突检测。
集成测试：双平台策略下发、状态检测、日志。
模糊测试：包解析器、策略解析器。
性能测试：PPS、吞吐、并发连接、新建连接率、时延。
安全测试：注入、越权、CSRF、SSRF、签名校验。
兼容性测试：Linux 发行版/内核、Windows 版本矩阵。

13.1.1 跨平台语义契约测试
维护一份与语言/平台无关的共享语义 fixture（JSON 格式），包含边界场景：CIDR 边界
重叠、端口区间端点、协议通配、方向组合、状态检测建连/拆除时序、分片处理。Linux
编译器和 WFP 编译器分别读取同一 fixture，输出各自的判定结果，CI 中比对差异。
任何一侧语义漂移都会导致测试失败。这比"双平台行为对比测试"更可执行，因为它把
一致性从人工观察变成了 CI 强制契约。

实现落点（见 `docs/policy-engine.md`）：
- fixture：`internal/semantic/testdata/semantic_contract.json`，含合法用例
  （CIDR 边界重叠、端口区间端点、协议通配、方向组合、状态时序、分片）与
  "必须被拒绝"用例（同优先级冲突、IPv6、Linux 无法表达的 process、两侧都未
  实现的 user）。
- 差分预检：`crossguard preflight -f policy.json`，按 L1 → L2 → L3 执行，
  L3 用策略自身的决策边界（CIDR 首末地址与相邻越界地址、端口端点±1、协议/方向
  展开、new/established、后续分片）生成确定性抽样矩阵，两侧判定不同即拒绝下发；
  `-l4` 追加 `nft --check --file` 的运行时 dry-run（不改运行时）。
- 发布门禁：CI 中 `go test -run Matrix ./internal/semantic/` 与对
  `examples/*.json` 的 preflight 必须全绿，矩阵差异不接受"已知差异"豁免。

13.1.2 失效模式注入测试
见 13.3。

13.2 验收标准（两档口径）

PoC 口径（阶段 1 出口）：
功能正确性 + 日志格式对齐 + 双平台可演示。

企业级 MVP 口径（阶段 2 出口）：
在功能正确性之外，必须同时满足以下四项 P0 门禁：
门禁              具体要求
G1 安全下发       每次 ApplyPolicy 之前，Linux 侧定时回滚已武装且可验证；
                  Windows 侧驱动同步原语已就绪；ConfirmApply 仅在管理通道
                  探针成功后调用
G2 失效可预期     数据面进程崩溃/僵死、管理面不可达、驱动蓝屏恢复后，系统的网络
                  行为符合预设的 fail-closed/fail-open 策略，且有自动化测试证明
G3 语义一致性     共享语义契约 fixture 在 Linux/WFP 编译目标上全部通过，无未解释
                  差异
G4 供应链基线     发布制品具备 SBOM、Sigstore/cosign 签名与来源证明；安装包签名
                  校验有效；依赖锁定与漏洞扫描无阻断级问题
                  （门禁项 RG-01…RG-14 与体检结论见 docs/release-gates.md）

只有满足 G1-G4 的版本才可称为"企业级 MVP"。阶段 2 的 10-14 周应定义为"内部受控
企业级 MVP"，而非对外承诺的企业级交付。

13.3 失效模式验收清单（必测）
以下每一项都需要受控注入并记录证据：
1) Linux Agent 进程崩溃：nft 规则集是否继续生效？崩溃是否导致规则被清空
   （相当于 fail-open）？
2) Linux 定时回滚超时触发：在候选规则集导致管理通道不可达的场景下，回滚是否在
   预定时间内自动恢复管理可达性？
3) Windows 驱动蓝屏后：系统重启后是否存在残留的 WFP 过滤器？过滤器数量是否与
   最后确认的策略版本一致？
4) 管理面不可达：Agent 是否继续以最后已确认的策略独立运行？重连后是否拒绝降级或
   错误版本对齐？
5) nftables 规则集与预期编译产物 drift：Agent 是否检测到指纹不匹配并告警？
6) WFP 驱动在 ALE 层 pending 操作被第三方终结：在模拟 flowDeleteFn 触发后，
   FwpsCompleteOperation0 是否被正确阻止，不发生悬空指针解引用？

第 6 项直接对应 WFP 已公开确认的竞态条件：FwpsCompleteOperation0 在底层 TCP
endpoint 被第三方强制拆除后，completionContext 不会被 WFP 失效化，继续调用会
导致对已释放内存的访问和蓝屏；官方文档未记载该竞态，也没有提供验证
completionContext 有效性的 API，驱动必须自行用 flowDeleteFn + Rundown
Protection 做同步。如果驱动团队在阶段 0 没有解决这一同步原语，后续所有 Windows
功能测试的安全性都不可信。


14. 供应链与发布门禁
--------------------------------------------------------------------------------
发布流水线在原有 lint / test / build / sign 基础上增加：
门禁        要求
SBOM        每次发布生成并归档构建时 SBOM，覆盖直接与传递依赖
制品签名    二进制、安装包、驱动包使用 Sigstore/cosign 或等效机制签名，绑定
            构建来源
来源证明    记录制品与构建流水线、源码提交的对应关系（SLSA 或等效证明）
依赖锁定    锁定文件纳入版本控制，CI 中校验锁定一致性
驱动签名链  WFP 驱动具备 Microsoft WHCP 签名；安装包签名证书与 EV 证书链完整

2026 年企业软件供应链的基线已经明确：制品签名和来源证明（Sigstore、SLSA 或
等效机制）是绑定制品与构建过程的必要实践，不再是可选的"加分项"。


15. 开发规范与协作
--------------------------------------------------------------------------------
15.1 代码规范
Go：gofmt、golangci-lint、单元测试覆盖率 >= 70%。
Rust：rustfmt、clippy、cargo test。
C/C++：静态分析、模糊测试、内存检查；内核驱动必须通过 Driver Verifier。
提交规范：Conventional Commits。
代码评审：至少 1 名资深工程师；驱动代码需 1 名内核方向评审人。

15.2 CI/CD
- 每次提交：lint、单元测试、构建。
- 合并前：集成测试、安全扫描、语义契约测试。
- 发布：签名、SBOM、变更日志、回滚包、来源证明。
- 制品仓库：二进制、安装包、校验和。

15.3 分支策略
main 保护分支。
feature/* 功能分支。
release/* 发布分支。
热修复分支。


16. 里程碑与交付物
--------------------------------------------------------------------------------
阶段                     周期       交付物                              口径
阶段 0：立项与设计       3-4 周     架构、策略模型、威胁模型、API 草案； 设计评审通过 +
                                    WFP 驱动预研启动，最小 callout 可加载 驱动同步原语原型
阶段 1：双平台 PoC       6-8 周     Linux nftables PoC（含定时回滚）、   PoC 可演示
                                    Windows PoC、统一日志；
                                    HLK 预检通过
阶段 2：受控 MVP         10-14 周   策略引擎 L3 语义预检、管理 API、     内部受控企业级
                                    RBAC、审计、安装包；                 MVP
                                    G1-G4 门禁全部满足
阶段 3：企业级增强       4-8 个月   集中管理、灰度下发、HA、WFP 正式     可对外交付
                                    驱动微软签名、性能优化
阶段 4：演进             持续       应用识别、域名过滤、VPN、SIEM 深度   -
                                    集成

关键修正：阶段 2 的交付口径从"企业级 MVP"改为"内部受控企业级 MVP"，对外客户交付
最早在阶段 3 后期。阶段 3 的"WFP 正式驱动"之所以能够放入 4-8 个月，前提是驱动
工作流已在阶段 0 启动且阶段 1 通过 HLK 预检；如果驱动在阶段 2 之后才启动，阶段 3
的该交付物不可承诺。


17. 风险与应对
--------------------------------------------------------------------------------
风险                  原应对                      修订后应对
Windows 驱动蓝屏/     PoC 用 WinDivert，尽早启动  阶段 0 独立工作流；flowDeleteFn
签名/兼容性           WFP                         + Rundown Protection 作为驱动
                                                  P0 设计约束；HLK 预检为阶段 1
                                                  出口
平台策略语义分歧      统一模型 + 抽象层            增加 L3 编译前语义预检 + CI
                                                  契约测试，将分歧检测从运行时
                                                  前移到编译期
Linux 规则变更自锁    原子生效 + 失败回滚          定时回滚武装 + 管理通道自验证
                                                  作为 ApplyPolicy 的前置条件，
                                                  不可绕过
fail-closed 声明与    策略中指定 fail-open/        失效模式注入测试逐项证明；
实际不符              fail-closed                  nft flush ruleset 类操作在规范
                                                  中禁止
供应链完整性          依赖锁定、SBOM、签名         纳入发布门禁；驱动 WHCP 签名
                                                  与制品 Sigstore 签名并行
管理面被攻破          管理面隔离、MFA、RBAC、TLS   增加管理面自锁防护作为安全属性；
                                                  审计日志哈希链
MVP 周期膨胀          锁定主机防火墙范围           区分 PoC 与受控企业级 MVP 两个
                                                  口径；G1-G4 不达标不冠以
                                                  "企业级"
性能不达标            先 nftables，后 eBPF/XDP     保留；建立性能基线并纳入阶段 3
                                                  门禁


18. 团队分工建议
--------------------------------------------------------------------------------
角色            职责
架构师          总体架构、策略模型、平台抽象、技术评审
Linux 工程师    nftables/eBPF Agent、conntrack、定时回滚、日志
Windows 工程师  WFP callout 驱动、ETW、驱动签名认证（需 WDM/KMDF 与 WFP
                实战经验，阶段 0 即投入）
后端工程师      策略引擎（含 L3 语义预检）、管理 API、RBAC、审计
前端工程师      管理控制台
测试工程师      单元、集成、性能、安全、兼容性、语义契约、失效注入测试
DevOps          CI/CD、打包、签名、SBOM、来源证明、发布、监控


19. 一句话执行结论
--------------------------------------------------------------------------------
架构不变，顺序变。WFP 驱动从阶段 3 前移到阶段 0 并行启动；Linux 侧的定时回滚与
管理通道自验证从"最佳实践"升格为 ApplyPolicy 的硬性前置条件；跨平台策略语义
一致性从人工对比转为 CI 强制契约；fail-closed 从配置声明转为失效注入测试证据。
阶段 2 交付"内部受控企业级 MVP"，对外企业级交付放到阶段 3——这是本完整版与
原版之间最实质的修正。

================================================================================
                                文档结束
================================================================================