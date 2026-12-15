# CrossGuard

[![CI](https://github.com/YanMo5/FireWall/actions/workflows/ci.yml/badge.svg)](https://github.com/YanMo5/FireWall/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

CrossGuard 是一个面向单机服务器的主机防火墙与运维控制台：Linux 侧用 nftables 实现默认拒绝、状态检测、抗滥用、暴力破解封禁和可回滚的安全下发；管理面提供策略版本、L1-L4 门禁、审计哈希链、RBAC、运维面板和真实数据面日志。

> 品牌：`CrossGuard`；命令名：`serverfw`；协议/策略版本：`firewall/v1`。

## 当前状态

| 能力 | 状态 |
| --- | --- |
| Linux nftables 数据面 | 已实现；单节点生产部署验证 |
| 安全下发（Prepare/timer/probe/Confirm/Rollback） | 已实现 |
| 策略门禁 L1/L2/L3/L4 | 已实现 |
| 审计哈希链 + 链头见证 | 已实现 |
| RBAC / 登录限流 / 锁定 | 已实现 |
| 管理面 TLS 1.3 | 已实现；参考部署使用本地 CA |
| SSH key-only 参考加固 | 已实现；来源 CIDR 仍待固定网络 |
| 单节点 mTLS gRPC agent 外联 | 单节点闭环已打通 |
| Windows 用户态 WFP / 驱动骨架 | 已有实现与测试；未完成生产验收 |
| 多节点 / 签名 SafetyTicket | 设计定稿，未实现 |
| MFA | 接口存在；TOTP/WebAuthn 未接线 |
| WAF / eBPF / L7 | 不在当前交付范围 |

CI 状态：`linux`、`windows`、`coverage`、`supply-chain` 四个 job；覆盖率门禁为每包 70%。

## 核心能力

- **默认拒绝**：只放行策略明确列出的服务和方向；IPv6 未建模流量显式 drop。
- **服务暴露面**：`spec.services` 展开为入向 allow 规则，支持来源 CIDR/any、端口、协议和日志开关。
- **安全下发**：只有在回滚 timer 已武装、外部管理探针通过后才确认；失败保留回滚，不拆安全网。
- **可审计**：审计行 SHA-256 链接、`seq/prevHash/hash` 和 `.audit-head` 见证；只读接口可校验整条链。
- **抗滥用**：invalid 状态、SYN/ICMP/UDP/HTTP 速率、按源新建连接和并发限制；SSH 暴力破解进入 `cg_ban4`。
- **可观测**：nft counter、限速内核日志经 journald 进入 `/logs`，Prometheus 文本指标在 `/api/v1/metrics`，部署视图在 `/ui`。
- **可恢复**：确认后的规则集写 `applied.nft` + SHA-256；启动时校验后加载，失败加载 fail-closed 应急表。
- **无第三方 Go 依赖**：`go.mod` 只有标准库；最小 gRPC 传输使用标准库 HTTP/2 + mTLS。

## 快速开始

### 环境

- Linux：Debian/Ubuntu + systemd + nftables；
- Go：见 `go.mod`（当前 `go 1.26.12`）；
- Windows：用于交叉构建和 WFP 单元测试；本地 agent apply 需管理员。

```bash
git clone https://github.com/YanMo5/FireWall.git
cd FireWall
go test ./...
go vet ./...
go build -trimpath -o dist/serverfw ./cmd/serverfw
```

### 单机部署

完整步骤见 [部署教程](docs/部署教程.md)，包括：

1. 生成本地 CA/server 证书；
2. 写入 0600 的 bootstrap 管理员口令；
3. 安装 `packaging/serverfw.service`；
4. 安装 `packaging/crossguard-restore.service`；
5. 启动并验证 `https://127.0.0.1:8443/healthz`；
6. SSH 隧道访问 `/ui`。

最小开发启动（不执行真实 apply）：

```bash
./dist/serverfw serve \
  -addr 127.0.0.1:8443 -insecure-http \
  -data-dir ./data -admin-user admin -admin-password "replace-with-strong-password"
```

> 生产不要使用 `-insecure-http`。生产示例使用 `-tls-cert` / `-tls-key`，并把 `-probe-url` 改为 HTTPS。

### 访问面板

管理面只监听回环：

```bash
ssh -N -L 9443:127.0.0.1:8443 user@SERVER
```

浏览器打开 `https://127.0.0.1:9443/ui`；首次需要信任本地 CA。账号和密码见服务器 root-only 文件，不要在仓库保存。

## 架构

```text
cmd/serverfw              CLI、serve 入口、备份、发布检查
internal/api              HTTP API、RBAC、会话、策略生命周期、Dashboard/UI
internal/policy           策略 schema/语义校验、管理服务
internal/semantic         双目标差分、共享 contract、L3 矩阵
internal/agent/linux      nftables 渲染、Prepare/Apply/Confirm/Rollback、持久化
internal/agent/rpc        最小 mTLS gRPC（HTTP/2 Pull/Push）agent 外联
internal/agent/windows    WFP 用户态/驱动骨架
internal/platform        DataPlane 接口与安全下发 Engine
internal/audit            哈希链审计与 SIEM 外送
internal/compliance       23 项安全基线
internal/metrics          traffic 采样与指标
packaging/                 systemd unit、restore 脚本、Nginx 参考配置
waf-project/               现有 WAF 选型/PoC 材料（非当前交付能力）
```

## 关键安全不变量

- `ApplyPolicy` 只能经 `platform.Engine` 的安全下发流程调用；直接调用被架构测试拦截。
- 规则集必须带指纹注释；无指纹或指纹不匹配返回 drift。
- 安全下发必须先武装回滚 timer，再探测管理通道，最后才能 confirm。
- 回滚只重建 `table inet cg`，不清空宿主机其他 table。
- 确认后的规则集写 `applied.nft` + SHA-256；boot restore 失败时加载 SSH+loopback 的应急表。
- 管理面 TLS 1.3；明文只允许显式回环开发模式。

## 文档

- [部署教程](docs/部署教程.md)
- [管理 API](docs/management-api.md)
- [服务器防火墙](docs/server-firewall.md)
- [Linux Agent](docs/linux-agent.md)
- [策略引擎](docs/policy-engine.md)
- [安全基线](docs/security-baseline.md)
- [测试计划](docs/test-plan.md)
- [失效注入](docs/failure-injection.md)
- [失败卡 FI-08](docs/issues/FI-08.md)
- [SafetyTicket 签名化设计](docs/adr/0006-signed-safety-ticket.md)
- [服务器部署记录](docs/server-deployment-2026-12-10.md)
- [更新日志](CHANGELOG.md)
- [AI 上下文](AI_CONTEXT.md)

## 参考部署

2026-12-14 的参考部署状态：

- policy v5 applied，agent `appliedVersion=5`；
- 管理面 TLS 1.3，HTTP 8443 返回 400；
- SSH key-only：密码登录/root 直接登录关闭；
- 仅 80 公网；8080/5432 已从 compose host publish 删除；
- score 13/D：主要剩余项是 SSH 来源 any、MFA 未接线、基线 partial 和 root 服务；
- 内核 6.12.121 已安装；真实 reboot/FI-08 证据由服务器本地 maintenance timer 执行。

详细记录见 [部署记录](docs/server-deployment-2026-12-10.md)。

## 测试与 CI

- 本地：`go test ./...`、`go vet ./...`、`gofmt -l cmd internal`；
- CI：`.github/workflows/ci.yml`，包含 Linux/Windows 构建测试、覆盖率、fuzz smoke、架构红线、安全基线、govulncheck、gitleaks、grype；
- race：`go test -race ./...` 需要 cgo/gcc，在 CI 执行；
- 真实内核 integration：`-tags integration` 会修改 `table inet cg`，必须在独立 Linux VM/维护窗口执行，不应在生产机直接跑。

## 已知限制

- **多节点**：当前文件型 Store 是单节点；共享存储/HA 未实现。
- **远程 agent**：单节点 mTLS gRPC 已打通；独立远程 agent、证书分发和签名 SafetyTicket 未完成。
- **MFA**：仅有 `MFAVerifier` 接口，TOTP/WebAuthn 尚未接线。
- **root 服务**：本地 agent 的 `systemd-run` 回滚 timer 仍需要 root；计划拆分特权 Unix socket helper。
- **SSH 来源**：参考部署是 key-only，但 22 仍对 any；需要固定 CIDR/VPN 才能收紧。
- **Docker forward**：`-docker-forward` 放行 docker0/br-* 的 IPv4 forward；新增 host publish 会绕过 input 策略，必须同步审查。
- **Windows**：用户态 WFP 与驱动骨架有代码/测试，但未完成真实 Windows 提权环境、HLK 和签名验收。
- **WAF/eBPF/L7**：未实现；`waf-project/` 只是选型/PoC 材料。

## License

Apache License 2.0，见 [LICENSE](LICENSE)。
