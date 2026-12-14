# 维护窗口：2026-12-15 02:00–03:00（Asia/Shanghai）

目标：完成 v5 后的内核升级与真实重启演练。

> 2026-12-13：端口收紧和 v4 apply 已完成；2026-12-14 已推进到 v5，
> 管理面切换 TLS 1.3、SSH 改为 key-only（见
> [server-deployment](server-deployment-2026-12-10.md)）；内核 6.12.121 已安装但
> **尚未 reboot**。
>
> 2026-12-14：agent 定时提醒两次延迟，已改为**服务器本地 systemd timer**，不依赖
> 会话在线：
> - `crossguard-maintenance-reboot.timer`：2026-12-14 18:00 UTC
>   （2026-12-15 02:00 Asia/Shanghai）预检/备份/reboot；
> - `crossguard-maintenance-post.timer`：18:15 UTC 写重启后证据；
> - post 脚本已改为 `https://127.0.0.1:8443/healthz` + 本地 CA；
> - 预检和 post 脚本均已 dry-run，未触发 reboot。

## 0. 依赖审计结论

- backend：SPRING_DATASOURCE_URL=jdbc:postgresql://postgres:5432/campus_health，
  走 Docker 内部网络，**不需要**宿主机发布 5432。
- frontend：location /api/ { proxy_pass http://backend:8080; }，
  走 Docker 内部网络，**不需要**宿主机发布 8080。
- 80 必须保留（frontend）。
- 8080 历史 NAT 计数约 2.6 万，但抓包 25 秒无外部流量；视为公网扫描/历史健康检查。
  若维护窗口内发现真实直连 API 客户端，立即恢复 8080 发布。
- 5432 历史 NAT 计数为 0。

因此：

- **5432：从 compose 删除 host publish，v5 从 input 服务中删除。**
- **8080：从 compose 删除 host publish，v5 从 input 服务中删除；API 统一走 80 的 /api/。**
- 容器仍通过 Docker network 暴露内部端口，不改为 host network。

## 1. 窗口前

- [ ] 确认 CrossGuard v3 已 applied、applied.nft/checksum 存在
- [ ] 确认 restore 已改为 fail-closed：缺文件/校验失败会加载仅放行 SSH+loopback 的应急表
- [ ] serverfw backup 生成 store + audit-head 备份
- [ ] 备份 /home/YanMo/campus-health-platform/docker-compose.yml
- [ ] docker ps 三容器 healthy/up
- [ ] nft list table inet cg、systemctl is-enabled crossguard-restore
- [ ] 保留云厂商控制台/带外通道
- [ ] 记录 uname -r、nft list ruleset、docker inspect ports
- [ ] 公告维护窗口，停止业务变更

## 2. 收紧 5432/8080

1. 备份 compose 后，删除 postgres 的 ports: - "5432:5432" 和 backend 的
   ports: - "8080:8080"；保留 frontend 80:80。
2. docker compose up -d backend postgres（只重建这两个服务）。
3. 验证：
   - curl http://127.0.0.1:80/ 200
   - curl http://127.0.0.1:80/api/... 走 frontend → backend 正常
   - 外部 8080/5432 连接失败
   - backend 日志能连 postgres；postgres healthy

## 3. v5 策略

v5 文档：campus-health-host，spec.services 只保留 ssh/22、http/80、console/8443，
删除 app/8080、postgres/5432；出向 DNS/NTP/HTTP/HTTPS 不变。
本地文件：F:\FireWall\.cache\campus-health-host-v5.json
（v5 已 applied；TLS probe 已实测）。

通过 API：

1. 当前 policy 已是 v5 applied；本轮不复用旧 v4 步骤
2. POST .../validate
3. POST .../dry-run
4. POST .../apply，agentIds=["agt_local"]，version=4

应用后验证：

- nft list chain inet cg input 没有 8080/5432 allow
- nft list chain inet cg forward 仍有 docker0/br-* accept
- log 前缀包含 action=accept/drop，version=4
- SSH 22、HTTP 80、loopback 8443 正常
- ops/summary 重新评分；/audit/verify ok
- agent appliedVersion=5
- applied.nft.sha256 权限仍是 0600

## 4. 内核升级 + 真实重启

1. sudo apt-get update
2. sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y upgrade
3. sudo reboot（维护窗口内；必须已有带外通道）
4. 从本地轮询 SSH 恢复（最多 10 分钟）。

## 5. 重启后检查清单

- [ ] uname -r 为升级后的内核（目标 6.12.121+deb13）
- [ ] systemctl is-active crossguard crossguard-restore docker
- [ ] systemctl is-enabled crossguard-restore
- [ ] nft list table inet cg 存在
- [ ] nft list chain inet cg forward 含 docker0/br-* accept
- [ ] nft list chain inet cg input 无 8080/5432 allow、含 limit rate 10/second
- [ ] curl --cacert /home/YanMo/crossguard-ca.crt https://127.0.0.1:8443/healthz 200；
      /ui 200（HTTPS）
- [ ] GET /audit/verify ok
- [ ] GET /agents appliedVersion=5
- [ ] 公网 80 200；公网 8080/5432 拒绝；SSH 正常
- [ ] docker ps 三容器 Up/healthy
- [ ] 生成新备份 + audit-head
- [ ] 记录 evidence/FI-08/<ts>/：重启前后 ruleset、restore journal、端口探针、verdict

## 6. 回滚

- 端口：恢复 compose 备份，docker compose up -d backend postgres。
- 策略：CrossGuard 回滚到 v3；或删除 table inet cg 清除 CrossGuard 规则。
- Boot restore：若 restored 规则导致管理不可达，带外控制台删除 table inet cg，
  修复 applied.nft/checksum 后再启动。
- 不允许在 applied.nft 校验失败时继续加载；脚本会改为加载应急 fail-closed 表
  （SSH+loopback，forward drop），不会把主机留在无防火墙状态。

## 7. 约束

- 本轮不碰多节点、WAF、eBPF、Windows 驱动。
- SafetyTicket 签名化设计见 ADR-0006，本轮只定稿设计。
