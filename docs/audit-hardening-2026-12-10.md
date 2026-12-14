# 审计子系统加固记录（2026-12-10）

本记录对应“底层审计：功能与缺陷”评审后的按序修复。目标不是把单机审计包装成
WORM，而是把能闭环的失败路径闭环，并把不能闭环的边界写清楚。

## 1. 已修复

| 缺陷 | 修复 | 回归 |
| --- | --- | --- |
| 成功登录记成 anonymous/none | `auditLoginAs` 写入真实 `actorId/actorRole/statusCode`；成功审计失败时撤销刚创建的会话并 500，登录不成立 | `TestLoginAuditCarriesAuthenticatedActor` |
| 登录坏 JSON、限流、锁定、会话失败无审计 | 所有入口写 `auth.login`，带 400/401/429/500 状态 | `internal/api` 登录测试 |
| hardening / protection.verify / user.create 审计失败仍成功 | 改为 self-audited 预写 started，审计不可写则拒绝变更；成功/失败写 completion | `TestProtectionVerifyIsAuditedAndRoleGated` 等 |
| 变更 handler panic 留下孤立 started 行 | `auditRequest` 使用 `defer`；panic 写 failed/500 后重新抛出；completion 用 `context.WithoutCancel` | 路由审计测试 |
| 限流 429 / Host 拒绝无审计 | 通过 `auditDenial` 预算写入 `auth.denied`，避免洪泛打爆审计 | `internal/api` 限流/主机测试 |
| 近一小时拒绝/登录数被 500 截断 | `Store.CountAudit` 精确计数；`accessPosture` 不再用 `Limit:500` | `TestAuditFiltersAndCount` |
| 查询不能按 requestId/IP/path/status/role | `AuditFilter` 扩展；`GET /audit` 解析 role/method/path/requestId/sourceIp/status/order | `TestAuditFiltersAndCount` |
| 最新优先分页会被新行顶偏 | desc 使用 seq 游标：下一页只取 `seq < 上一页最后 seq`，追加不影响旧页 | `TestAuditFiltersAndCount` |
| 每次 /readyz、/posture、/ops/summary 全量重算链 | `VerifyAudit` 按 `(seq,len)` 缓存；append/load 自动失效 | API 全量测试 |
| 无链头见证，旧备份可无痕回滚 | 快照同锁写 `store.json.audit-head`；`OpenFileStore`、`backup` 校验；缺见证拒绝，`audit-seal` 迁移 | `TestAuditHeadRejects*`、`TestAuditSeal*` |
| 链头可被一起伪造 | 设置 `CROSSGUARD_AUDIT_KEY` 后头带 HMAC；密钥应在数据目录外 | `TestAuditHeadMACRejectsTamper` |
| syslog 不含 seq/hash/status/path | RFC5424/CEF 增加 seq/hash/prevHash/statusCode/method/path；CR/LF 全字段转义 | `internal/audit/syslog` |
| syslog 无 TLS | `tls://` + TLS 1.3，支持 `-syslog-ca` 与 mTLS cert/key | syslog/arch 测试 |
| 备份无校验和/固定 temp/未 fsync | 备份报告带 SHA-256；唯一 temp；写后 fsync；同时写 `.audit-head` | `cmd/serverfw` |
| 控制台看不到审计明细 | 新增“审计日志”页：过滤、desc 分页、链校验、详情抽屉、NDJSON 导出 | UI 静态/安全测试、`TestAuditExportIsNDJSONAndRoleGated` |

### 验证记录

- `go test ./... -count=1`：全包通过。
- `go vet ./...`：通过。
- Chrome headless（1440×1100）打开 `/ui#/audit`：页面显示、过滤/分页/链校验可用，
  `Runtime.exceptionThrown` 与 console error 均为空；截图见
  `.cache/preview/audit-page-1440.png`。
- `serverfw backup` 测试断言报告 SHA-256 长度 64 且写出 `.audit-head` 副本。

## 2. 迁移

已有 `-data-dir` 升级后第一次启动前：

```bash
serverfw audit-seal -data-dir /var/lib/crossguard
```

命令只在见证**缺失**时写入；已有但 seq/hash/entries 不匹配的见证会被拒绝，不能靠
覆盖掩盖回滚。HMAC 部署应在 `/etc/crossguard/audit.env` 设置
`CROSSGUARD_AUDIT_KEY`，并保证该文件在数据目录之外；首次启用或轮换密钥用
`audit-seal -rekey`，它仍要求结构匹配，只重算 MAC。

备份现在同时产生 `backup.json` 和 `backup.json.audit-head`；恢复必须两份一起替换。

## 3. 明确未闭环

- **外部 WORM/锚点**：本地见证能发现“只换 store.json”的回滚；攻击者若能同时回滚
  store 与 head，且没有 HMAC 密钥/外部锚点，仍无法证明新鲜性。生产需把链头定期
  发布到 S3 Object Lock/WORM 或 SIEM 侧独立留存。
- **数据面日志**：`LogEvent`/`AppendLogs` 已定义，但本构建没有生产消费者，`/logs`
  在真实部署中通常为空；包判定尚未进入审计链。
- **留存/轮转**：审计链不能删行；本地文件仍会随变更增长，留存/轮转依赖外部归档，
  本次未实现可验证的 checkpoint/prune。
- **syslog 队列**：逐条同步 dial，SIEM 故障只记本地日志；无磁盘队列/重试/背压指标。
- **文件系统**：快照/备份未做目录 fsync，也没有跨进程 store 锁；Windows 上 0600
  不是 DACL 证据（F-10）。
- **G4**：不受本次审计修复影响，G4 证据仍未闭环，禁止宣称通过。
