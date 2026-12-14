# 数据面板与防护加固（2026-12-09）

- 范围：管理面运维视图（`/ui`）与主机/管理面防护的收口项
- 原则：面板只呈现运行事实；未实现的能力仍显示“需外接/未知”，不因改版而升级状态

## 1. 防护加固

| 项 | 变化 | 证据 |
| --- | --- | --- |
| 审计链尾部截断 | `LoadSnapshot` 不再只走 `VerifyChain`，同时要求 `len(audit) == seq`；删除尾部行、保留完整前缀的截断会被拒绝加载 | `TestLoadRefusesTailTruncatedAudit` |
| 备份失败语义 | `serverfw backup` 在链/长度校验失败时非零退出且不写文件，避免脚本只检查退出码时归档截断副本 | `TestBackupRefusesWhatItCannotVerify` |
| systemd 首次启动 | Unit 增加 `-admin-user` 与 `EnvironmentFile=-/etc/crossguard/bootstrap.env`；引导口令只用于第一次创建管理员，可用后删除 | `TestSystemdUnitIsLockedDown`、`TestServeRestartsWithoutABootstrapPassword` |
| 浏览器安全头 | 增加 `Permissions-Policy`、`Cross-Origin-Opener-Policy`、`X-Permitted-Cross-Domain-Policies`、`X-Robots-Tag`；CSP 增加 `object-src/manifest-src/worker-src 'none'` | `TestSecurityHeadersBaseline`、`TestDashboardAssetsCarryHardenedHeaders` |
| 内联事件 | 移除 `index.html` 的 `onclick`，抽屉/遮罩/关闭键改为 `addEventListener`；测试禁止内联事件属性与 `javascript:` URL | `TestDashboardHasNoInlineHandlers` |
| CSRF 完整性 | 复验提交、退出、防护档修改统一带 `X-CSRF-Token`（Cookie 双提交模式），不再只依赖会话 Cookie | 手工 CDP 验证；代码见 `csrfHeaders()` |
| 关闭防护的确认 | 关闭任一防护前弹出确认抽屉，明确“降低防护 + 写入审计”；确认后才 PUT | 手工 CDP 验证（抽屉出现/取消/关闭） |
| 阈值编辑 | 管理员可在防护策略页调整速率、突发、并发、暴破端口/阈值；服务端仍做 0..上限与速率/突发成对校验 | 手工 CDP 验证（SYN 抽屉两个输入）；服务端校验在 `Hardening.Validate` |

## 2. 数据面板

- **信息层级**：评分环 + 基线分解、四层防线（基线/暴露面/主机防护/审计链）、
  告警分级筛选、防护态势、遥测曲线、动态观测、可搜索主机表。
- **视觉**：深色玻璃卡片、极光背景与网格、统一状态色（ok/warn/bad/external/unknown）、
  等宽数字、细滚动条；状态色只表达运行事实，未知/需外接不伪装成通过。
- **图表**：1/3 分钟窗口、入向面积 + 出向曲线、悬停十字线与读数、按 1/2/5 级刻度
  选择可读上限；缺样本仍显示“—”，不画成 0。
- **交互**：hash 路由（`#/dashboard`、`#/module/19`，支持前进/后退）、
  告警级别筛选、主机/暴露面搜索、基线状态筛选与抽屉详情、模块页深链、
  Escape 关闭抽屉、焦点陷阱、`/` 聚焦主机搜索。
- **响应式**：≥1500 六列 KPI；≤1500 三列两行；≤1024 侧栏变抽屉；
  ≤760 两列；≤380 单列；430px 下无横向溢出（CDP 实测 0px）。
- **性能与稳定**：标签页隐藏暂停轮询、失败 2s→30s 退避、主机表签名去抖、
  模块列表重建保留滚动位置、请求 15s 超时。
- **会话卫生**：退出/401 清理内存中的上次会话视图状态与事件流。

## 3. 验证

- `gofmt -l cmd internal`：空
- `go test ./... -count=1`：14 个包全部通过（含新增 UI/审计/部署测试）
- `node --check internal/api/ui/app.js`：通过
- 本地 mock API + 无头 Chrome（CDP）实测：
  - 首屏 KPI/告警/23 个模块导航/四层防线均渲染；
  - 告警“严重”筛选 2/6；主机搜索 “win” 命中 1 台；
  - 关闭防护触发确认抽屉，取消后抽屉关闭；SYN 阈值抽屉 2 个输入；
  - 基线 5 组/5 段分布，partial 筛选 12 项；
  - popstate 切到规则审计，抽屉 Escape 关闭；
  - 430px 两列 KPI、侧栏抽屉开关、横向溢出 0；
  - `Runtime.exceptionThrown` 与页面 `window.__errors` 均为空。

## 4. 边界（未因本次改版改变）

- 无远程 Agent 传输层；非 `-local-agent` 部署仍没有机群数据面；
- Windows 用户态 WFP 无每规则计数/洪泛限速/暴破封禁；
- 整机重启后的 Linux 策略恢复（FI-08）仍未闭环；
- IPS/WAF/AV/应用识别/HA/GeoIP 仍标注“需外接”。
