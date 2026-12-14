# ADR-0006：SafetyTicket 签名化（定稿）

- 状态：**设计定稿，代码未实现**
- 日期：2026-12-10
- 关联：`platform.SafetyTicket`、`platform.RequireArmedTicket`、
  `internal/agent/rpc`、FI-08 后续多主机工作

## 1. 背景

当前 `SafetyTicket` 的安全边界是 **进程内 notarisation registry**：
`platform.Engine.Apply` 在管理进程里 mint ticket，`RequireArmedTicket` 在同一进程
消费它。单节点 gRPC loopback 能工作，是因为管理面和 agent 在同一个进程；
跨进程/远程 agent 无法验证管理面 mint 的 ticket，这是当前不能把 gRPC 传输
当作多主机完成的原因。

签名化要让 **管理面签发的 ticket 可被另一个进程的 agent 验证**，同时保留
“无 ticket 不 apply、ticket 一次性、过期即拒绝”的约束。

## 2. 定稿决策

| 决策 | 结论 |
| --- | --- |
| 算法 | Ed25519（管理面私钥签名，agent 只持公钥） |
| 序列化 | RFC 8785 JSON Canonicalization Scheme（JCS）后签名 |
| 作用域 | ticket 绑定 agentId、platform、policyId/version、semanticFingerprint、candidateChecksum |
| 有效期 | 默认 2 分钟；允许 ±30 秒时钟偏差 |
| 一次性 | 128-bit 随机 nonce + ticketId；agent 本地 replay cache 拒绝重复 |
| 传输 | mTLS gRPC；agent 额外校验管理面客户端证书身份 |
| 私钥 | 管理面 Ed25519 私钥放 KMS/HSM 或 root-only 0600 文件，不进策略/日志 |
| 公钥 | 随 agent 注册包下发；keyId 支持轮换和 overlap |
| 失败方向 | 签名/时间/作用域/重放任一失败都拒绝 apply，主机不变 |

## 3. 线格式

```json
{
  "ticketVersion": 1,
  "ticketId": "tkt_...128bit...",
  "agentId": "agt_local",
  "policyId": "pol_...",
  "policyName": "campus-health-host",
  "policyVersion": 3,
  "platform": "linux",
  "semanticFingerprint": "sha256:...",
  "candidateChecksum": "sha256:...",
  "issuedAt": "2026-12-10T03:00:00Z",
  "notBefore": "2026-12-10T03:00:00Z",
  "expiresAt": "2026-12-10T03:02:00Z",
  "nonce": "base64url-128bit",
  "keyId": "cg-mgmt-2026-12",
  "signature": "base64url-ed25519"
}
```

签名对象是除 `signature` 外的 JCS 字节。`ticketId` 和 `nonce` 都必须由
`crypto/rand` 生成，不能用时间戳/序号代替。

## 4. Agent 校验顺序

1. mTLS 对端是受信管理面证书；证书 SAN/身份与部署配置一致。
2. ticket schema/version 合法，字段无未知项。
3. `agentId` 等于本 agent；`platform` 等于本数据面。
4. 当前时间在 `notBefore..expiresAt` 内，且未超过最大 TTL。
5. `keyId` 在受信公钥集中，签名用 Ed25519 验证通过。
6. 本地 session 处于 `probed`，`semanticFingerprint`、`candidateChecksum` 与
   ticket 完全一致；candidate 文件 hash 再核对一次。
7. replay cache 没有该 ticketId/nonce；插入缓存（原子）。
8. 消费 ticket 后才调用 `ApplyPolicy`；失败不得回滚消耗标记。

Confirm/Abort 只携带 ticketId，经 mTLS；它们不再重新签名，但必须绑定到
同一 session，且 Confirm 仍需本地 `StateProbed`。

## 5. 生命周期

```text
Engine.Prepare
  -> agent PrepareSafeApply (arm rollback)
  -> Engine mint signed ticket (TTL 2m)
  -> agent ApplyPolicy: verify signature + local armed session
  -> external probe
  -> ConfirmApply (ticketId, mTLS)
```

如果签名在 apply 前失败，agent 保持 rollback armed；如果 probe 失败，现有
abort/timer 逻辑不变。

## 6. 密钥与轮换

- 管理面每个部署一对 Ed25519 密钥；`keyId` 写入 ticket。
- Agent 注册包包含 `keyId -> publicKey`，可同时信任新旧两把 key。
- 轮换：新 key 先下发到所有 agent，再切管理面签名 key，最后移除旧 key。
- 私钥丢失：立即吊销 keyId，重新注册 agent；已签未用 ticket 在 TTL 后失效。
- 不允许把私钥放进 policy、UI、审计 detail 或镜像层。

## 7. 与现有代码的兼容

- 保留 `platform.RequireArmedTicket` 作为单进程/测试的 legacy gate。
- 新增 `platform.SignedTicket` + `VerifySignedTicket`（agent 侧）；
  `ApplyPolicy` 在远程 transport 下先验签，再消费本地 ticket。
- 远程路径**必须**启用签名；单节点 loopback 可选（当前先 legacy）。
- 不在本 ADR 中实现多节点调度/共享 Store；只定义 ticket 跨进程信任。

## 8. 验收测试

- 有效签名的 ticket：apply 成功，ticket 被消费一次。
- 改任意字段/签名：拒绝，主机不变。
- 过期/未生效/时钟超差：拒绝。
- 其他 agentId/platform/policy fingerprint/candidate hash：拒绝。
- 重放同一 ticket：第二次拒绝。
- mTLS 客户端证书错误：握手失败/拒绝。
- 私钥不在日志、审计 detail、策略 JSON 中出现。

## 9. 明确不做

- 不把 Ed25519 私钥放 agent。
- 不用共享 HMAC 密钥替代非对称签名。
- 不在本 ADR 中实现多节点 Store、HA 或 WAF。
- 不以“mTLS 已加密”替代 ticket 签名；mTLS 只证明通道对端。
