# 20.255.57.156 部署记录（2026-12-10）

> 通用安装步骤见 [部署教程](部署教程.md)。

## 1. 目标与环境

- 目标：`YanMo@20.255.57.156:22`
- 系统：Debian GNU/Linux 13 (trixie)，x86_64，内核 6.12.115
- 资源：898 MiB RAM / 1 GiB swap / 63 GiB 根盘（39%）
- 现有业务：Docker `campus-health-frontend`（80）、`campus-health-backend`（8080）、
  `campus-health-postgres`（5432）
- 已安装：`nftables 1.1.3`（`/usr/sbin/nft`）
- 观察：`mariadb.service` failed；apt 提示内核待升级，未重启主机

## 2. 部署形态

- 二进制：`/usr/local/bin/serverfw`
- 服务：`/etc/systemd/system/crossguard.service`，已 enable + active
- 数据：`/var/lib/crossguard`（root:root 0600 文件）
- 监听：`https://127.0.0.1:8443`，TLS 1.3 环回；**未对外暴露**
- 本地 agent：`agt_local`，`ready=true`
- 管理面以 root 运行，但保留
  `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`、`ProtectSystem=strict` 等
  systemd hardening。
- 本地 agent 的 apply 走 **agent 外联 mTLS gRPC**（`-agent-rpc-loopback`）：
  管理面监听临时 HTTP/2 端口，agent 主动 dial、长轮询取命令并回推结果；
  双向证书是进程内临时 CA，不落地私钥。
- `-applied-ruleset /var/lib/crossguard/applied.nft`；`crossguard-restore.service`
  已 enable，启动时做 checksum + `nft --check` 后加载。
- 原因：本地 agent 的 rollback timer 需要 `systemd-run` 创建系统级 transient
  unit；`User=crossguard` 会因 systemd/polkit 交互认证失败。
- 管理员初始口令：`/root/crossguard-initial-admin.txt`（0600）
- 审计 HMAC 密钥：`/etc/crossguard/audit.env`（0600）
- 管理面 TLS：`/etc/crossguard/tls/{ca.crt,server.crt,server.key}`；
  本机 CA 已加入系统信任，`-probe-url https://127.0.0.1:8443/healthz`；
  客户端 CA 副本：`/home/YanMo/crossguard-ca.crt`。
- SSH：key-only，`PasswordAuthentication no`、`PermitRootLogin no`、
  `MaxAuthTries 3`；22 仍对 any，来源 CIDR 待定。
- `bootstrap.env` 已删除，重启不需要引导口令

## 3. 策略与下发

- policy：`campus-health-host`
- id：`pol_f5a5af7f7d1bae83`
- 状态：`applied`，version 5
- 规则（v5）：SSH 22、HTTP 80、console 8443（loopback）；8080/5432 host publish
  已从 compose 删除，input 不再有 8080/5432 allow
- 出向：DNS 53、NTP 123、HTTP 80、HTTPS 443
- 主机级开关：`-docker-forward -allow-loopback`
- L1/L2/L3 + L4 `nft --check` 通过；apply 200，agent state `applied`，
  ConfirmApply 完成，rollback timer inactive。

## 4. Boot restore 与日志

- `applied.nft`（root 0600）+ `applied.nft.sha256` 已由 v3 ConfirmApply 生成；
- 手工测试：`nft delete table inet cg` 后
  `systemctl restart crossguard-restore.service` 成功加载，健康检查 200、HTTP 80 200；
  （oneshot 已 active 时 `start` 不会重跑，测试必须用 `restart`；boot 不受影响。）
- `crossguard-restore.service` 已 enabled、active(exited)；
- nftables 规则日志改为“独立 log 规则 + limit rate 10/second burst 20 packets”，
  超限只跳过日志、不影响随后的 accept/drop；journald 已看到 `CG policy=...` 行。
- `internal/agent/linux/journal.go` + `cmd/serverfw/logingest.go` 已接通：
  service 日志显示 `nft log consumer connected`，`GET /api/v1/logs` 已返回
  `agent_id=agt_local/rule_id=svc-ssh` 的真实内核日志；日志流断开后自动重连。
- 日志存储改为最多 10000 行 + 2 秒合并快照，避免每个 500ms batch 重写整个 store。
- `/api/v1/metrics` 新增 `crossguard_logs_dropped_total`，当前为 0；
  日志批次失败会累计该 counter 并保留 warning。
- `crossguard-restore.service` 已去掉 `ConditionPathExists`：缺文件/校验失败不会跳过，
  而是加载 fail-closed 应急表（SSH+loopback，forward drop）；当前正常加载
  `applied.nft`，文件权限 0600。
- nft 日志前缀新增 `action=accept/drop`；v4 apply 后同时修正 `version`。
- **未做真实整机重启/断电演练**，FI-08 仍不能标 G2 pass。
- SSH 已改为 key-only：`PasswordAuthentication no`、`PermitRootLogin no`、
  `MaxAuthTries 3`；配置在 `/etc/ssh/sshd_config.d/00-crossguard-hardening.conf`
  （必须排在同为 first-match 的 cloud-init 50 文件之前），已用新连接验证公钥登录。
  22 仍对 any 开放，固定来源 CIDR/VPN 待定。
- 维护窗口已改为服务器本地 systemd timer：
  - `crossguard-maintenance-reboot.timer`：2026-12-14 18:00 UTC
    （2026-12-15 02:00 Asia/Shanghai）；
  - `crossguard-maintenance-post.timer`：18:15 UTC 写重启后证据；
  - 预检和 post 脚本已 dry-run；当前仍未 reboot（6.12.115）。

## 4.1 v4 与端口收紧（2026-12-13）

- compose 删除 postgres `5432:5432`、backend `8080:8080`；只保留 frontend `80:80`。
- `docker compose up -d --no-build backend postgres` 重建两个容器；随后
  `docker compose restart frontend` 刷新 Nginx 的 backend DNS（否则旧 IP 会 502）。
- 已把 Nginx 配置挂载为 `./nginx-default.conf`，加入
  `resolver 127.0.0.11 valid=10s ipv6=off` 和变量 `proxy_pass $backend`，
  后续 backend 重建不再依赖手工 restart frontend。
- v4/v5 apply 成功：services=3、agent appliedVersion=5；input 无 8080/5432。
- 外网验证：80=200、`/api/`=404（反代可达）、8080/5432/8443 均超时。
- Nginx 配置挂载后再次验证 `/api/` 404、`/` 200，`nginx -t` 通过。
- nft 日志前缀已为 `action=accept version=5`；`/logs` 末页出现 v5/accept 行。
- score 从 0/D 到 **13/D**；SSH 22 仍 any，仍不是高等级。
- 仍待做：内核 6.12.121 真实 reboot + FI-08 断电/重启证据。

## 4.2 2026-12-13 服务器全量测试

- Linux 测试二进制 15/15 包通过，-test.shuffle=on 通过；
- fuzz 5 目标通过：ParseFingerprint/ParseAddress/ParsePort/FixtureLoad/CompilePolicy；
- E2E：policy v5、agent v5、TLS ok、score 13/D、audit ok、logs 末页 v5/accept、
  logs_dropped_total=0、nft input 无 8080/5432、restore v4 checksum/nft check、
  Docker 三容器、Nginx / 200 /api/ 404；
- 外网：80 200、8080/5432/8443 超时；
- 未跑：真实 reboot（02:00 窗口）、-race（服务器无 Go；CI 有）、
  destructive -tags integration（需独立 VM）。

## 5. 验证

- `nft list chain inet cg forward` 含 `docker0`/`br-*` accept；
  `input` 含 `iifname "lo" accept` 和 SSH/HTTP/app/postgres/console allow。
- 外部 `http://20.255.57.156/` 200，`:8080/` 404（服务可达而非拦截）。
- 本机 `:5432` TCP 可连；公网 5432 仍被外部网络策略阻断（非 CrossGuard）。
- SSH 仍可登录；管理面 8443 外部不可连（仅环回）。
- Docker 三个容器仍 Up，HTTP/Postgres 工作。
- 当前评分 **13 / D**：services=3、anySource=2、highFindings=3（v4 applied；SSH 22 仍对 any）。
- v3 apply 通过 agent 外联 mTLS gRPC 完成；agent `appliedVersion=3`，
  `table inet cg` 保持；nft input 规则出现 `limit rate 10/second` 日志规则。
- 备份：
  `/root/crossguard-backup-20261214-020804-v5-tls.json`
  + `.audit-head`；审计链 `ok`（106 条）。

## 6. 仍存在的边界

1. **重启恢复代码已接，真实重启证据未闭环**：`applied.nft` + checksum +
   `crossguard-restore.service` 已安装并通过手工 delete/restore 测试；但没有做真实
   断电/重启演练，不能把 FI-08 标成 G2 pass。重启前仍需确认该 unit 在目标机
   boot 顺序中实际执行。
2. **管理面 TLS 已启用**：`https://127.0.0.1:8443`，TLS 1.3 + 本地 CA；
   仍只允许 SSH 隧道/VPN 访问，未对外暴露。
3. **root 运行**：这是本地 agent rollback timer 的当前前提；仓库默认
   `User=crossguard` unit 只适合不执行 apply 的管理面。
4. **策略仍较宽（v4 待维护窗口）**：backend 使用 `postgres:5432` 内部服务名，
   frontend 使用 `backend:8080` 内部代理；计划删除两个 host publish，并在 v4
   删除 input 的 8080/5432。SSH 22 仍对 `any` 开放；维护窗口后再评分。
5. **gRPC 目前是单节点闭环**：agent 外联 mTLS gRPC（Pull/Push）和本地 plane 已打通；
   但 `SafetyTicket` 的 notarisation registry 仍是进程内状态，跨进程/远程 agent 还需要
   签名 ticket 或 agent 侧 arm registry，不能把当前实现直接当作多主机完成。
   签名化设计已定稿：[ADR-0006](adr/0006-signed-safety-ticket.md)。
6. **Docker 规则只覆盖 `docker0`/`br-*`**：自定义 bridge 名称、Swarm/overlay 需扩展。
7. **内核待重启**：apt 已提示，本次为避免中断未重启。
8. **原 SSH 私钥 ACL 过宽**：测试使用临时受限副本，已删除；原文件未改，建议收紧。
