# ADR 0005：抗滥用基线是否进入语义指纹

- 状态：已决定（2026-11-19）
- 相关：internal/agent/linux/render.go、internal/semantic/semantic.go

## 背景

Linux 渲染器无条件内置四条抗滥用基线（invalid 丢弃 / 全局 SYN 限速 / 按源新建限速 / 按源并发上限）。它们不是策略语义，也不是可开关配置。

原提议：把它们纳入 SemanticFingerprint，让 L3 覆盖。审视后不成立：

- 指纹的定义是“同一策略在两个目标上行为相同”。基线是平台能力，WFP 侧当前无等价实现；
- 若放入共享指纹，Linux 有值、Windows 为 nil，指纹必然不同，L3 会对每条策略判为分歧，发布门禁整体失效；
- 若两边都填相同值，等于在指纹里记录一个 Windows 未兑现的承诺。

## 决定

1. 基线不进入 SemanticFingerprint；
2. 它进入渲染产物与 ScriptChecksum：任何基线改动都会改变 L4 脚本校验和，可被审计发现；
3. WFP 侧缺口显式记为已知差异（docs/wfp-driver.md §10、enterprise-readiness P1），不用指纹“补齐”；
4. 待 WFP 实现等价限速后，再评估是否升级为策略字段 spec.hardening（那时指纹才应包含）。

## 后果

- L3 只证明策略语义一致，不证明平台防护一致——这是诚实边界；
- 基线改动不会静默：nft -c 验证 + 脚本校验和变化 + 姿态板 dataplane-abuse 条目；
- 新增 archtest：Fingerprint 不得引用 baseline 字段，防止未来有人顺手加进去破坏门禁。
