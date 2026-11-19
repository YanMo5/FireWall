-- CrossGuard 管理面 PostgreSQL schema（v1）
--
-- 这份文件是 C 切片（持久化）的契约：Store 接口的每个方法在这里都有明确的
-- 事务边界与约束，任何后端实现都必须满足这些不变量，否则"断电后审计链仍 ok、
-- 版本号不回退、状态转移不可跳步"这三条承诺就不成立。

BEGIN;

-- ---------- 身份 ----------
CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin','auditor','viewer')),
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    disabled        BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL,
    last_login_at   TIMESTAMPTZ
);

-- 会话只存 token 的 SHA-256：数据库转储不能直接变成可用 cookie。
CREATE TABLE sessions (
    token_hash  BYTEA PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(user_id);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);

-- ---------- 策略 ----------
CREATE TABLE policies (
    id                    TEXT PRIMARY KEY,
    name                  TEXT NOT NULL UNIQUE,
    version               INTEGER NOT NULL CHECK (version >= 1),
    status                TEXT NOT NULL CHECK (status IN
        ('draft','validated','dry_run_ok','applying','applied','aborted','rolled_back')),
    document              TEXT NOT NULL,
    checksum              TEXT NOT NULL,
    semantic_fingerprint  TEXT NOT NULL,
    targets               TEXT[] NOT NULL DEFAULT '{}',
    default_action        TEXT NOT NULL DEFAULT '',
    rule_count            INTEGER NOT NULL DEFAULT 0,
    created_by            TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL
);

-- 版本不可变：只允许 INSERT，禁止 UPDATE/DELETE（见文件末尾的触发器）。
CREATE TABLE policy_versions (
    id                    TEXT PRIMARY KEY,
    policy_id             TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version               INTEGER NOT NULL,
    document              TEXT NOT NULL,
    checksum              TEXT NOT NULL,
    semantic_fingerprint  TEXT NOT NULL,
    validation            JSONB,
    created_by            TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL,
    UNIQUE (policy_id, version)
);

-- ---------- 主机 ----------
CREATE TABLE agents (
    id                   TEXT PRIMARY KEY,
    hostname             TEXT NOT NULL,
    os                   TEXT NOT NULL,
    version              TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL CHECK (status IN ('online','offline','degraded')),
    last_seen            TIMESTAMPTZ NOT NULL,
    applied_version      INTEGER NOT NULL DEFAULT 0,
    ruleset_fingerprint  TEXT NOT NULL DEFAULT '',
    ruleset_checksum     TEXT NOT NULL DEFAULT '',
    policy_id            TEXT,
    enrolled_at          TIMESTAMPTZ NOT NULL
);

CREATE TABLE agent_policy (
    agent_id              TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    policy_id             TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version               INTEGER NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('pending','applied','aborted','rolled_back')),
    checksum              TEXT NOT NULL,
    semantic_fingerprint  TEXT NOT NULL,
    applied_at            TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, policy_id)
);

-- ---------- 日志与审计 ----------
CREATE TABLE logs (
    id          BIGSERIAL PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    ts          TIMESTAMPTZ NOT NULL,
    policy      TEXT NOT NULL DEFAULT '',
    version     INTEGER NOT NULL DEFAULT 0,
    rule_id     TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL DEFAULT '',
    direction   TEXT NOT NULL DEFAULT '',
    proto       TEXT NOT NULL DEFAULT '',
    src         TEXT NOT NULL DEFAULT '',
    dst         TEXT NOT NULL DEFAULT '',
    sport       INTEGER NOT NULL DEFAULT 0,
    dport       INTEGER NOT NULL DEFAULT 0,
    process     TEXT NOT NULL DEFAULT '',
    "user"      TEXT NOT NULL DEFAULT '',
    payload     JSONB
);
CREATE INDEX logs_agent_ts_idx ON logs(agent_id, ts DESC);
CREATE INDEX logs_ts_idx ON logs(ts DESC);

-- 审计是系统记录：只允许 INSERT。seq 与 prev_hash 由写入方在事务内计算。
CREATE TABLE audit_logs (
    seq           BIGSERIAL PRIMARY KEY,
    id            TEXT NOT NULL UNIQUE,
    ts            TIMESTAMPTZ NOT NULL,
    actor_id      TEXT NOT NULL,
    actor_name    TEXT NOT NULL,
    actor_role    TEXT NOT NULL,
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id   TEXT NOT NULL DEFAULT '',
    outcome       TEXT NOT NULL,
    method        TEXT NOT NULL DEFAULT '',
    path          TEXT NOT NULL DEFAULT '',
    status_code   INTEGER NOT NULL DEFAULT 0,
    source_ip     TEXT NOT NULL DEFAULT '',
    user_agent    TEXT NOT NULL DEFAULT '',
    request_id    TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    prev_hash     TEXT NOT NULL,
    hash          TEXT NOT NULL UNIQUE,
    CHECK (detail IS NOT NULL)
);
CREATE INDEX audit_ts_idx ON audit_logs(ts DESC);
CREATE INDEX audit_action_idx ON audit_logs(action, ts DESC);
CREATE INDEX audit_outcome_idx ON audit_logs(outcome, ts DESC);

COMMIT;

-- =====================================================================
-- 事务边界（Store 实现必须逐条满足）
-- =====================================================================
--
-- 1) UpdatePolicy（追加版本 + 推进头行，单事务）
--      BEGIN;
--        SELECT version, status FROM policies WHERE id=$1 FOR UPDATE;   -- 行锁
--        -- 冲突检查：传入的 p.Version 必须等于 cur.Version+1
--        -- 状态检查：canTransition(cur.status, p.status) 必须为真
--        INSERT INTO policy_versions (...) VALUES (...);
--        UPDATE policies SET version=$2, status=$3, document=$4, checksum=$5,
--               semantic_fingerprint=$6, targets=$7, default_action=$8,
--               rule_count=$9, updated_at=now() WHERE id=$1;
--      COMMIT;
--
-- 2) SetPolicyStatus（CAS，绝不覆盖别人的转移）
--      UPDATE policies SET status=$3, updated_at=now()
--       WHERE id=$1 AND status=$2;                     -- 0 行 = 冲突
--
-- 3) AppendAudit（链只能有一个写者）
--      BEGIN;
--        SELECT pg_advisory_xact_lock(4242);            -- 会话级串行化
--        SELECT seq, hash FROM audit_logs ORDER BY seq DESC LIMIT 1;
--        -- 校验：计算出的 prev_hash 必须等于上一行 hash（链断裂则拒绝写入）
--        INSERT INTO audit_logs (seq, id, ts, ..., prev_hash, hash) VALUES (...);
--      COMMIT;
--      注意：seq 由 BIGSERIAL 分配，但 hash 计算依赖 seq，因此实现先 INSERT 拿到
--      seq 再 UPDATE hash 是不允许的（会破坏只追加语义）。推荐用
--      nextval('audit_logs_seq') 先取号，再在同一个事务里 INSERT。
--
-- 4) 重启恢复
--      启动时执行 VerifyAudit 等价 SQL：按 seq 升序扫描，校验 hash 重算与
--      prev_hash 链接；任何不符 → /readyz 503，且拒绝新的写入。

-- =====================================================================
-- 不可变性
-- =====================================================================
CREATE OR REPLACE FUNCTION cg_forbid_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER policy_versions_append_only
    BEFORE UPDATE OR DELETE ON policy_versions
    FOR EACH ROW EXECUTE FUNCTION cg_forbid_mutation();

CREATE TRIGGER audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION cg_forbid_mutation();
