# CrossGuard 管理面 API：认证、RBAC、审计与安全下发编排

本文对应 `AI_CONTEXT.md` 第 8 节（8.1 认证与权限、8.2 核心 API、8.3 错误码规范），
描述**已经实现**的契约。实现位置：

| 关注点 | 代码 |
| --- | --- |
| 服务装配、TLS 下限、`ServeTLS` | `internal/management/server.go` |
| 路由表（唯一注册点）、中间件链 | `internal/management/routes.go` |
| 认证、CSRF、限流、审计中间件 | `internal/management/middleware*.go` |
| RBAC 矩阵（数据而非 switch） | `internal/management/rbac.go` |
| 策略生命周期与 L1-L4 闸门 | `internal/management/handlers_policy.go`、`handlers_apply.go` |
| 安全下发编排（不碰数据面） | `internal/management/apply.go` |
| 错误信封与状态码映射 | `internal/management/errors.go` |
| 进程入口（本仓库唯一的 socket 绑定） | `cmd/crossguard/serve.go` |

设计红线：本包**没有任何**代码路径能到达 `ApplyPolicy`。它只能拿到
`platform.DataPlane`，而只有 `platform.Engine.Apply` 会铸造 notarised ticket 并武装
回滚；详见 `docs/adr/0003-management-apply-orchestration.md`。

## 1. 启动：`crossguard serve`

```bash
export CROSSGUARD_ADMIN_PASSWORD='...'          # 推荐：避免出现在进程列表/历史里
crossguard serve -addr 127.0.0.1:8443 \
                 -tls-cert server.pem -tls-key server.key \
                 -admin-user admin \
                 -probe-url https://agent-01:9443/healthz
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8443` | 监听地址；管理面只开这一个端口（8.1） |
| `-tls-cert` / `-tls-key` | 空 | 必须成对出现；缺省则必须显式 `-insecure-http` |
| `-insecure-http` | `false` | 明文 HTTP，**仅允许环回地址**，供本地开发 |
| `-admin-user` | 空 | 首次启动创建的管理员用户名（必填，无默认账号） |
| `-admin-password` / `CROSSGUARD_ADMIN_PASSWORD` | 空 | 引导管理员口令，至少 12 字符 |
| `-probe-url` | 空 | 每次下发后探测的带外管理地址；为空则**所有下发都会被拒绝** |
| `-probe-timeout` | `10s` | 单次探测超时 |
| `-session-ttl` | `8h` | 会话绝对有效期 |

启动时的拒绝规则（全部有单元测试覆盖）：口令太短、缺少 `-admin-user`、证书与私钥
不成对、未显式允许却在非环回地址上跑明文、探测地址是明文且非环回。

进程会明确播报它**做不到**的事，而不是让运维在失败时才发现：

- 存储是内存实现：用户、策略、审计链在重启后消失（单节点/评估用）；
- 本构建没有 Agent 传输层：每个下发都会被拒绝，任何主机都不会被改动；
- 未配置 `-probe-url` 时，探测步骤无法执行，因此下发一律拒绝；
- 明文模式下会话 cookie 是 `Secure`，浏览器不会回传，本地客户端应使用 Bearer 模式。

TLS 下限由 `management.TLSConfig()` 统一给出（TLS 1.3，`h2`/`http/1.1`）；
`internal/archtest` 会扫描源码，任何没有把 `MinVersion` 钉到 `tls.VersionTLS13` 的
`tls.Config` 字面量都会让构建失败。

## 2. 认证与会话（8.1）

| 项目 | 契约 |
| --- | --- |
| 凭据 | 会话 cookie `cg_session`（UI）或 `Authorization: Bearer <token>`（机器客户端） |
| Cookie 属性 | `HttpOnly`、`Secure`、`SameSite=Strict`、`Path=/api/v1` |
| Bearer 申请 | 登录请求带 `X-CrossGuard-Auth-Mode: bearer`，响应体出现 `token` 字段 |
| CSRF | 仅 cookie 模式的双提交：不安全方法必须带 `X-CSRF-Token`，值与登录响应的 `csrfToken` 一致；Bearer 客户端豁免（不是环境凭据） |
| 会话失效 | `POST /api/v1/auth/logout` 立即删除会话；超过 `-session-ttl` 自动失效 |
| 登录失败 | 未知用户与错误口令同样耗时（PBKDF2 空转）、同样文案，且都写审计行 |
| MFA 预留 | 账户 `mfaEnabled=true` 但未配置校验器时**失败关闭**：`403 forbidden`，绝不忽略该标志 |
| 限流 | 登录：按来源 IP，`0.2/s`、突发 `5`；其余 API：按主体（用户 id，退化到 IP），`20/s`、突发 `40`；超限 `429` + `Retry-After` |
| 请求体 | 默认 `1 MiB`，超限即拒绝，不截断 |
| Host 校验 | `Config.AllowedHosts` 非空时启用；`serve` 保持为空（单机环回/显式 TLS 主机名由部署决定） |

## 3. RBAC 矩阵（8.1：管理员 / 审计员 / 只读用户）

矩阵写在 `rbac.go` 的 `Matrix()` 里——是数据，不是 `switch`。路由表只声明“需要哪个
权限”，`authorize()` 未知角色/未知权限一律拒绝（fail-closed）。`internal/management`
的测试会解析下面这张表并与代码比对，两边任何一方漂移都会失败。

<!-- rbac:begin -->
| 权限 | admin | auditor | viewer |
| --- | --- | --- | --- |
| `policy:read` | ✓ | ✓ | ✓ |
| `policy:write` | ✓ | - | - |
| `policy:validate` | ✓ | - | - |
| `policy:apply` | ✓ | - | - |
| `policy:rollback` | ✓ | - | - |
| `agent:read` | ✓ | ✓ | ✓ |
| `log:read` | ✓ | ✓ | ✓ |
| `audit:read` | ✓ | ✓ | - |
<!-- rbac:end -->

授权**先于**资源查找：越权用户请求一个不存在的策略会得到 `403` 而不是 `404`，
因此无法用状态码差异枚举资源是否存在。


## 4. 端点清单（8.2）

路由表 `routes.go:routeTable()` 是**唯一**的注册点，下表与它逐条对应（测试会核对）。
集合端点统一返回 `{"items":[...],"nextCursor":"..."}`，错误统一返回
`{"error":{"code","message","details"}}`。

| 方法 | 路径 | 权限 | 审计动作 | 说明 |
| --- | --- | --- | --- | --- |
| `POST` | `/api/v1/auth/login` | 公开 | `auth.login` | 登录；cookie 或 Bearer 模式 |
| `POST` | `/api/v1/auth/logout` | 仅认证 | `auth.logout` | 销毁会话 |
| `GET` | `/api/v1/auth/session` | 仅认证 | - | 当前主体、角色、权限、CSRF、`authMode` |
| `GET` | `/api/v1/policies` | `policy:read` | - | 策略列表（按 name/status 过滤、游标分页） |
| `POST` | `/api/v1/policies` | `policy:write` | `policy.create` | 创建策略；**保存前**先过 L1-L3 闸门 |
| `GET` | `/api/v1/policies/{id}` | `policy:read` | - | 头行 + 文档 + 版本历史（审计取证用） |
| `PUT` | `/api/v1/policies/{id}` | `policy:write` | `policy.update` | 追加新版本；`expectedVersion` 不符返回 `409` |
| `POST` | `/api/v1/policies/{id}/validate` | `policy:validate` | `policy.validate` | L1-L3（含目标可表达性）并把结果落库 |
| `POST` | `/api/v1/policies/{id}/dry-run` | `policy:validate` | `policy.dry_run` | L4：目标 Agent 上预检；至少一个目标失败即 `422` |
| `POST` | `/api/v1/policies/{id}/apply` | `policy:apply` | `policy.apply` + `policy.apply.phase` | 安全下发（见第 5 节） |
| `POST` | `/api/v1/policies/{id}/rollback` | `policy:rollback` | `policy.rollback` | 恢复历史版本，**只**走 `Applier.Rollback` |
| `GET` | `/api/v1/traffic` | `agent:read` | - | 机群流量总览（大屏数据源）：每台上报主机的速率与规则命中，汇总为 fleet 合计 |
| `GET` | `/api/v1/posture` | `agent:read` | - | 防护态势总览：TLS/RBAC/限流/登录制动/审计链/门禁/回滚武装/漂移/主机健康 |
| `GET` | `/api/v1/users` | `user:manage` | - | 账户列表（不含口令哈希） |
| `POST` | `/api/v1/users` | `user:manage` | `user.create` | 创建账户（口令 ≥12 位，角色 admin/auditor/viewer） |
| `PATCH` | `/api/v1/users/{id}` | `user:manage` | `user.update` | 改角色/禁用；角色变更与禁用会同时吊销该账户全部会话 |
| `DELETE` | `/api/v1/users/{id}` | `user:manage` | `user.delete` | 删除账户；拒绝删除自己与最后一个管理员 |
| `POST` | `/api/v1/users/{id}/revoke-sessions` | `user:manage` | `user.revoke_sessions` | 吊销该账户全部会话，返回吊销数量 |
| `GET`/`PUT` | `/api/v1/hardening` | `user:manage` | `hardening.update` | 主机级防护档：四项抗滥用开关；关闭项写入审计（`disabled` 清单） |
| `GET` | `/api/v1/agents` | `agent:read` | - | Agent 清单与心跳状态 |
| `GET` | `/api/v1/agents/{id}/stats` | `agent:read` | - | 运行时计数（未接线时 `503 not_configured`） |
| `GET` | `/api/v1/agents/{id}/traffic` | `agent:read` | - | 流量采样：接口字节/包速率 + 规则命中数；未接线时 `503 not_configured` |
| `GET` | `/api/v1/agents/{id}/drift` | `agent:read` | - | 与版本表里 `semanticFingerprint` 比对 |

流量采样的返回体（`GET /agents/{id}/traffic`）：

```json
{
  "at": "2026-11-19T10:00:00Z",
  "interfaces": [{"name":"eth0","rxBytes":5000000,"rxBytesPerSecond":1024.5,
                  "txBytes":2000000,"txBytesPerSecond":512.0,
                  "rxPackets":4000,"rxDropped":0,"txPackets":1500,"txDropped":0}],
  "rules": [{"ruleId":"allow-https","action":"accept","packets":120,"bytes":9800,"packetsPerSecond":2.0}],
  "totals": {"rxBytes":5000000,"txBytes":2000000,"allowedPackets":120,"deniedPackets":30}
}
```

`rules` 只在宿主机的 nft 支持 JSON 导出时存在；`*PerSecond` 是相对上一次采样的差分，
计数器回退时归零。

## 总控大屏（`/ui`）

管理面自带一个无需构建步骤的静态大屏：

- `GET /ui`：HTML 外壳（公开静态资源，不含任何数据或凭据）；
- `GET /ui/app.css`、`GET /ui/app.js`：样式与脚本；
- 页面加载后先请求 `GET /api/v1/auth/session`：已登录则直接进入，否则显示登录表单（cookie 模式）；
- 进入后每 2 秒轮询 `GET /api/v1/traffic`，渲染机群合计、吞吐曲线、主机表与所选主机的规则命中。

安全约束：

- 大屏自身带 CSP `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`
  （覆盖 API 的 JSON 专用策略），无内联脚本、无外部 CDN、不可被 iframe 嵌入；
- 所有来自服务端的字符串都以 `textContent` 写入，不使用 `innerHTML`；
- 页面不内嵌 token：数据一律走浏览器自己的会话 Cookie（HttpOnly）。

单机部署可以直接让大屏显示本机流量：

```bash
crossguard serve -insecure-http -addr 127.0.0.1:8443 \
  -admin-user admin -admin-password '至少十二个字符' -local-agent
# 浏览器打开 http://127.0.0.1:8443/ui
```

`-local-agent` 把管理面所在主机登记为 agent（ID `agt_local`），每 15 秒心跳一次，
并通过 `Traffic` 采样器把本机 `/proc/net/dev` 与 `nft` 规则计数送进大屏；
非 Linux 主机上接口读数不可用，页面会显示采样错误而不是零值。

## 探针：`/healthz` 与 `/readyz`

- `GET /healthz`：只证明进程在服务，永远 200；
- `GET /readyz`：存储可读 + 审计链校验通过才 200，否则 503 并给出原因（`unready: audit chain: ...`）。
两者**不需要凭据**：需要凭据的探针无法报告"凭据存储本身挂了"。

## 防护态势（`/api/v1/posture`）

大屏顶部那条「防护态势」来自这个接口：它把产品内建的检测与措施聚合成一个可渲染的状态板，
每个条目只有四种状态：`ok`（成立）、`warn`（不成立/异常）、`idle`（健康但当前无对象，例如没有进行中的下发）、
`unknown`（本部署无法回答，例如数据面没有实现该探针）。

| id | 名称 | 判定依据 |
| --- | --- | --- |
| `tls` | 传输加密 | 监听是否启用 TLS（明文只允许回环） |
| `rbac` | RBAC | 静态：3 角色 / 8 权限，未知默认拒绝 |
| `rate-limit` | 限流 | 实际生效的三档速率 |
| `login-lockout` | 登录制动 | 近 1 小时失败登录次数 + 锁定策略 |
| `audit-chain` | 审计防篡改 | `VerifyAudit`：链完整性与尾部截断检测 |
| `deny-audit` | 拒绝合规 | 近 1 小时被拒绝的请求数（超预算只记日志） |
| `gates` | 策略门禁 | 策略生命周期计数（已应用/已回滚/草稿/中止） |
| `rollback` | 回滚武装 | 逐台 `ValidateRollbackArmability`：武装/空闲/异常 |
| `drift` | 规则漂移 | 逐台比对 `rulesetFingerprint` 与版本表 |

每台主机还单独给出 `health` / `rollback` / `drift` / `policy` 四项探针结果，
以及 `audit`（链状态）、`policies`（生命周期计数）、`access`（近 1 小时拒绝与登录统计）。
| `GET` | `/api/v1/metrics` | `agent:read` | - | Prometheus 文本格式（`version=0.0.4`）：姿态、审计链、策略、逐主机探针 |
| `GET` | `/api/v1/logs` | `log:read` | - | 数据面判决日志（AI_CONTEXT.md 9.2 字段） |
| `GET` | `/api/v1/audit` | `audit:read` | `audit.read` | 审计查询；**读取审计本身也被审计** |
| `GET` | `/api/v1/audit/verify` | `audit:read` | `audit.read` | 校验哈希链（第 6 节） |

相对 8.2 的表格，实现额外提供 `logout`、`session`、`audit/verify` 与策略详情
`GET /policies/{id}`：前三个是会话与取证的最小闭环，最后一个是不让运维为了看一眼
文档而拉整页列表。

## 5. 安全下发编排（对应 AI_CONTEXT.md 10.2）

策略状态机：

```
draft ──validate──▶ validated ──dry-run──▶ dry_run_ok ──apply──▶ applying ──▶ applied
                                                      │              │
                                                      │              ├──▶ aborted（被拒绝：回滚已武装/已恢复）
                                                      │              └──▶ partially_applied（部分生效且无法回滚）
terminal: applied / rolled_back / aborted（要再下发必须先出新版本）
```

`POST /policies/{id}/apply` 的拒绝顺序（每一步都发生在改动任何主机**之前**）：

1. `expectedVersion` 不符 → `423 management.stale_version`；
2. 文档完整性（checksum / fingerprint 与落库不一致）→ `409`；
3. 状态是 `applying` → `409 management.apply_in_flight`；已是 `applied` → `409`；
4. 状态为 `draft`/`validated`，**或**没有针对当前 checksum 的成功 L4 记录 →
   `423 management.dry_run_required`（“跑过一次 dry-run”不够，必须是**这一版**）；
5. 目标 Agent 离线/心跳过期 → `423 management.agent_offline`；
6. 审计预写行失败 → `500 audit_unavailable`，状态回退，主机不变。

通过后逐 Agent 走 `platform.Engine.Apply`（准备 → 武装回滚 → 应用 → 带外探测 →
确认/回滚）。响应：

- 全部确认：`200` + `ApplyReport`（`state=applied`）；
- 任一 Agent 在动到内核前拒绝：`423 safety_precondition_unmet`，`details` 就是
  `ApplyReport`，其中 `rollbackArmed` 列出仍处于武装状态的 Agent；
- 舰队中后段拒绝且自动回滚开启（默认）：先前的 Agent 被本 API 恢复，
  `autoRolledBack` 列出它们；
- 自动回滚被关闭或恢复失败：`423` + `state=partially_applied`——这是安全失败，
  不是 500，运维必须拿到逐 Agent 报告。

`ApplyReport` 关键字段：`policyId`、`version`、`state`、`agents[]`
（`agentId`、`state`、`phase`、`ticketId`、`semanticFingerprint`、`phases`、
`refusalCode`、`durationMs`）、`rollbackArmed[]`、`autoRolledBack[]`。

回滚请求需指定历史版本：

```json
{"version": 2, "agentIds": ["linux-01"], "reason": "verify ssh rollback"}
```

响应 `200` 携带 `policy`（新状态 `rolled_back`）、`version` 与逐 Agent
`results[]`（`agentId`、`platform`、`ok`、`error`）。版本不存在 → `404`，因此
“回滚到 0 顺便解除武装”这种请求不可达。

每次下发写两条主审计行（`policy.apply` 的 `started` 与 `succeeded`/`aborted`），
外加逐 Agent/逐阶段的 `policy.apply.phase` 行——所以一个在探测阶段挂住的下发在审计
里依然可见，而不是“从未发生”。

## 6. 审计链（防篡改）

- `Store.AppendAudit` 独占链规则：由存储分配 `seq`、`prevHash`、`hash`，调用方只提供
  载荷。因此并发写入也不会破坏链，链规则只有一处实现；
- `Store` 接口**没有**更新或删除审计的方法（append-only 是类型层面的约定）；
- `GET /api/v1/audit/verify` 永远返回 `200`：`{"ok":false,"entries":N,
  "firstBrokenSeq":K,"detail":"..."}` 表示“校验跑过了，并发现第 K 条断了”。断链同时
  以 `error` 级别写入服务日志；把验证结果做成 4xx/5xx 只会让监控误判为“接口挂了”；
- 每行审计都必须能回答：谁、做了什么、对哪个资源、从哪个 IP、哪个 `requestId`、
  结果如何（`actorId/actorUsername/actorRole/action/resourceType/resourceId/
  sourceIp/userAgent/requestId/outcome/statusCode`）。

## 7. 错误码（8.3）

```json
{"error":{"code":"management.dry_run_required","message":"policy pol_... v1 has not passed an L4 dry-run; run dry-run first"}}
```

| 状态 | `code`（典型值） | 含义 |
| --- | --- | --- |
| `400` | `invalid_argument` | 参数/JSON 错误（含未知字段、超大请求体） |
| `401` | `unauthenticated` | 无凭据、会话失效、口令错误（文案不区分用户是否存在） |
| `403` | `forbidden` / `csrf_failed` | 权限不足；cookie 模式缺 CSRF 令牌；账户要求 MFA 但未配置校验器 |
| `404` | `not_found` | 资源不存在（**在授权之后**才判断） |
| `409` | `policy_conflict` / `management.apply_in_flight` / `management.stale_version` | 名称或版本冲突、并发下发 |
| `422` | `validation_failed` | L1-L3 或 L4 校验未通过（`details` 带闸门报告） |
| `423` | `safety_precondition_unmet` | 安全下发条件未满足：回滚未武装、管理通道不可达、dry-run 缺失 |
| `429` | `rate_limited` | 触发限流；带 `Retry-After` |
| `500` | `internal` / `audit_unavailable` | 内部错误；审计不可写（此时请求被拒绝，主机未变） |
| `503` | `not_configured` / `agent_unreachable` | 能力未接线（如 L4 runner、统计）或 Agent 不可达 |

## 8. 已知边界（真实但不完整的地方）

| 限制 | 现状 | 影响 |
| --- | --- | --- |
| 持久化 | 仅内存 Store（另有 PostgreSQL 端口契约） | 重启丢策略与审计链；不可用于生产留存 |
| Agent 传输 | 本构建未接线（`noAgentTransport`） | 下发逐 Agent 失败，任何主机都不会改变 |
| L4 dry-run | 未配置 runner | `dry-run` 返回 `503`，因此 `apply` 必然被 423 拦住（安全方向正确） |
| 统计/漂移 | 依赖 Agent 上报 | 未接线时 `503`；不猜测 |
| MFA | 只有接口与失败关闭 | 真实校验器接入前，`mfaEnabled` 账户无法登录 |
| 多节点 | 单进程 | 会话与限流是进程内的；多节点需共享 Store/SessionStore |
