# ADR 0004：持久化策略——文件型后端先行，PostgreSQL 后接

- 状态：已决定（2026-11-19）
- 相关：docs/postgres-schema.sql、docs/enterprise-readiness.md P0-1

## 背景

`Store` 目前只有 `MemoryStore`：重启即丢用户、策略与审计链，`serve` 自己也会打 WARN。
PostgreSQL 实现是本目标，但当前构建环境无法引入驱动（零依赖红线 + 离线 + 无 PG 实例），
"写完却编译不过、也无法验证断电恢复"的实现不具备交付价值。

## 决定

1. 先实现 FileStore（单机持久化：append-only 日志 + fsync + 原子 rename），
   满足与 PostgreSQL 完全相同的 `Store` 契约；
2. PostgreSQL 实现延后到驱动与实例可用时，schema 与事务边界已冻结
   （docs/postgres-schema.sql），换后端不改接口、不改测试；
3. 两者共用同一份契约测试，FileStore 通过即证明契约可满足。

## FileStore 必须证明的不变量

| 不变量 | 验收方式 |
|---|---|
| 重启不丢 | 写入 → 关闭 → 同一目录重新打开 → 数据逐字节等价 |
| 链不断 | 重启后 `VerifyAudit` 仍 `ok`，且 `entries` 不回退 |
| 断电截断可恢复 | 人为截断日志尾部（半条记录）→ 打开时丢弃残行，链仍 `ok` |
| 状态转移不可跳步 | 复用 `canTransition`，非法转移返回冲突而不是落盘 |
| 写失败不污染 | 先写临时文件并 fsync，rename 成功后才返回成功 |

## 后果

- 单机部署从"演示"升级为"可重启"；
- 多节点仍需 PG（会话共享、并发写、只追加触发器）；
- P0-1 拆成 P0-1a（FileStore，本轮）与 P0-1b（PG，待环境）。
