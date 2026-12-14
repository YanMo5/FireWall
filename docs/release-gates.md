# CrossGuard 发布门禁与供应链检查报告（G4）

- 状态：门禁方案 v1 + 制品 `v1.0.0` 候选的体检报告（2026-11-19）
- 角色：DevOps / 供应链
- 关联：`docs/test-plan.md` §7（G4 行）、§8 缺口 1、§9（证据留存）；
  `AI_CONTEXT.md` 7（红线）、13（验收清单）；`docs/wfp-driver.md` §10（驱动构建与签名前置）

本文是**发布门禁的可执行方案 + 当前体检结论**。它遵守三条不可协商的规则，对应本次任务的
三条禁止条款：

1. **签名与 SBOM 是发布必要条件，不是加分项**：任一缺失即门禁失败，不出包、不上架。
2. **来源证明缺失或有任一条无法验证，一律不得放行**：不存在"手工补一份"、"下个版本补"、
   "先发后补"这类例外。
3. **证据必须可离线复核**：校验和 + 签名 bundle + provenance + SBOM 四件套必须同时归档，
   缺一件就等于没有签过。

本文自身受测试保护（`internal/archtest/release_test.go`）：`TestReleaseGatesAreBlocking`
解析第 2 节的 `RG-*` 行，要求 14 项齐全、每行 7 列、状态只能是 `未闭环`/`已闭环`、
`G4 子项` 必须落在六类之内、且任何行都不得把签名/SBOM/来源证明写成"可选/加分"；
`TestNoSuppressedCIGates` 禁止 `continue-on-error`、`|| true`、`set +e` 出现在
`.github/workflows/`。文档写不实或门禁被静默软化，CI 直接失败。

## 1. 制品清单与版本坐标

| ID | 制品 | 构建来源 | 目标平台 | 当前状态 |
| --- | --- | --- | --- | --- |
| ART-01 | `serverfw_linux_amd64`（CLI + `serve`） | `scripts/release/build.sh` | linux/amd64 | 脚本已具备，待 tag 运行 |
| ART-02 | `serverfw_linux_arm64` | 同上 | linux/arm64 | 脚本已具备，待 tag 运行 |
| ART-03 | `serverfw_windows_amd64.exe` | 同上 | windows/amd64 | 脚本已具备，待 tag 运行 |
| ART-04 | `CrossGuard-<ver>.msi`（Agent + CLI + 驱动安装） | WiX 构建 | windows/amd64 | 无 MSI 工程，未产出 |
| ART-05 | `cgcallout.sys` | `drivers/wfp/cgcallout.vcxproj`（WDK） | windows/amd64 | 仓库无 `.sys`，CI 不构建驱动 |
| ART-06 | `cgcallout.cat` | `Inf2Cat` + Microsoft attestation | windows/amd64 | 无 catalog，无提交记录 |
| ART-07 | `cgcallout.inf` | `drivers/wfp/cgcallout.inf` | windows/amd64 | 存在但未过 `InfVerif` |
| ART-08 | `serverfw-rollback-<prev>.tar.gz` | `scripts/release/rollback.sh` | 全部 | 脚本已具备，待签名 run |
| ART-09 | `sbom/`、`SHA256SUMS`、`*.sigstore.json`、`provenance.intoto.jsonl` | syft / cosign / SLSA 生成器 | —— | 流水线已接入，待 tag 运行 |

**版本坐标（唯一合法形式）**：`tag vX.Y.Z` + `commit SHA` + `build-env.txt`（Go/WDK/MSVC 精确版本）。
驱动版本号必须与 tag 对应：INF `DriverVer = <date>,<X.Y.Z.0>`，例如 `v1.0.0` ↔ `1.0.0.0`。

> 体检事实（2026-12-09 更新）：工作区已有 `.git`，但**没有 tag、没有 remote**。
> 因此当前仍不能在本机产出可复核的 tag+commit 坐标；release workflow 只在
> `refs/tags/v*` 上运行，并要求 `git describe --tags --exact-match` 等于 `VERSION`。
> **在真实 tag 之外构建出来的东西，不满足来源可追溯**；本地 `release-check` 会因此拒绝
> 把 `meta.json` 当成 GitHub 证据。

## 2. 门禁检查表

约定：命令中的 `<ver>` 形如 `1.0.0`，`<sha>` 为 tag 指向的 commit；证据根目录
`evidence/release/v<ver>/<yyyyMMddTHHmmssZ>/`（UTC，见第 7 节）。`G4 子项` 列只允许
`SBOM`、`cosign`、`provenance`、`安装包/驱动签名`、`依赖锁定`、`漏洞扫描` 六类
（与 `docs/test-plan.md` §7 G4 行逐字对应）。状态只允许 `未闭环` / `已闭环`。

| ID | 门禁项 | 命令 / 工具 | 通过判据 | 证据归档位置 | G4 子项 | 状态 |
| --- | --- | --- | --- | --- | --- | --- |
| RG-01 | 制品自证版本与提交 | `go build -trimpath -buildvcs=true -ldflags "-s -w -X main.version=v<ver> -X main.commit=<sha>" ./cmd/serverfw`，随后 `serverfw --version` 与 `go version -m` | `--version` 输出 `v<ver>+<sha>`；`go version -m` 含 `vcs.revision=<sha>`、`vcs.modified=false`、`-trimpath` | `evidence/release/v<ver>/<ts>/build/version.txt` | provenance | 未闭环 |
| RG-02 | 构建时 SBOM（源码层） | `syft dir:. -o spdx-json=sbom/source.spdx.json -o cyclonedx-json=sbom/source.cdx.json --source-name serverfw --source-version v<ver>` | 两份文件均生成且 `packages` 非空；`go list -m all` 的每个模块都出现在 SBOM 中（零第三方时至少显式记录 Go 标准库版本与 OS 组件） | `evidence/release/v<ver>/<ts>/sbom/source.spdx.json` | SBOM | 未闭环 |
| RG-03 | 每制品 SBOM 并与制品绑定 | 逐个 `syft file:<artifact> -o spdx-json=sbom/<artifact>.spdx.json`，再 `cosign attest --yes --predicate sbom/<artifact>.spdx.json --type spdx <artifact>` | 每个制品都有 SBOM；`cosign verify-attestation --type spdx` 通过，且 attestation 的 `subject.digest.sha256` 与该制品实测 sha256 一致 | `evidence/release/v<ver>/<ts>/sbom/<artifact>.spdx.json` | SBOM | 未闭环 |
| RG-04 | 制品签名（二进制与安装包） | `cosign sign-blob --yes --bundle dist/<artifact>.sigstore.json dist/<artifact>`（CI 内 keyless OIDC） | `cosign verify-blob --bundle <bundle> --certificate-identity-regexp '^https://github\.com/crossguard/crossguard/\.github/workflows/release\.yml@refs/tags/v.*$' --certificate-oidc-issuer https://token.actions.githubusercontent.com` 通过；禁止 `--insecure-ignore-tlog` | `evidence/release/v<ver>/<ts>/sig/<artifact>.sigstore.json` | cosign | 未闭环 |
| RG-05 | 来源证明（SLSA v1） | `slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml`，`base64-subjects` 传全部 sha256 | `slsa-verifier verify-artifact --provenance provenance.intoto.jsonl --source-uri github.com/crossguard/crossguard --source-tag v<ver> --print-provenance` 通过；provenance 的 `materials` 含 tag 指向的 commit，`buildType` 指向本仓库 release workflow | `evidence/release/v<ver>/<ts>/provenance.intoto.jsonl` | provenance | 未闭环 |
| RG-06 | 依赖锁定一致性 | `go mod tidy -diff`、`go mod verify`、`go list -m all`、`git diff --exit-code go.mod go.sum`；CI 全程 `GOFLAGS=-mod=readonly` | 三条命令均退出 0；`go list -m all` 只含本模块（零第三方依赖必须由 CI 断言而不是口头声明）；一旦出现 `require`，`go.sum` 必须同提交入库；workflow 中所有 `uses:` 按 commit SHA 固定并带版本注释 | `evidence/release/v<ver>/<ts>/deps/` | 依赖锁定 | 未闭环 |
| RG-07 | 漏洞扫描（源码可达性） | `govulncheck ./...` | 退出 0；任何 `Vulnerability affecting your code` 命中即阻断（仅"模块内存在但不可达"可作为记录项） | `evidence/release/v<ver>/<ts>/vuln/govulncheck.txt` | 漏洞扫描 | 未闭环 |
| RG-08 | 漏洞扫描（制品 / SBOM） | `grype sbom:sbom/source.cdx.json --fail-on high`（备用 `trivy sbom`）；另 `gitleaks detect --redact --no-banner` | 无 Critical/High 且已有修复版本；无 CISA KEV 命中；无硬编码凭据。阻断阈值见 §2.1 | `evidence/release/v<ver>/<ts>/vuln/grype.json` | 漏洞扫描 | 未闭环 |
| RG-09 | 驱动构建与 INF 校验 | `msbuild driver\wfp\cgcallout.vcxproj /p:Configuration=Release /p:Platform=x64`，`InfVerif.exe /w cgcallout.inf`，`Inf2Cat.exe /os:10_X64,10_GE_X64,Server10_X64 /driver:<dir>` | 编译零警告；`InfVerif /w` 无 error；`DriverVer` 日期与版本比上一发布严格递增；`.cat` 列出文件与 `CgCallout.CopyFiles.NTamd64` 一致 | `evidence/release/v<ver>/<ts>/driver/build.log` | 安装包/驱动签名 | 未闭环 |
| RG-10 | 驱动签名链（Microsoft attestation / WHCP） | 打包 CAB（`.sys` 加 `.inf`）提交 Partner Center attestation；返回后 `signtool verify /kp /v /c cgcallout.cat`、`Get-AuthenticodeSignature cgcallout.sys`、`certutil -verify -urlfetch cgcallout.cat` | 签名主体为 `Microsoft Windows Hardware Compatibility Publisher`；`/kp` 内核模式策略校验通过；证书链在断网机器上也能验证到受信根；目标机 `bcdedit` 显示 `testsigning No` 时仍能加载 | `evidence/release/v<ver>/<ts>/driver/sign/` | 安装包/驱动签名 | 未闭环 |
| RG-11 | 安装包 EV 签名与时间戳 | `signtool sign /fd sha256 /tr <RFC3161 URL> /td sha256 <Azure Trusted Signing 或 HSM 配置> CrossGuard-<ver>.msi`，随后 `signtool verify /pa /v` | MSI 与内嵌 `.sys`、`.cat` 均可验证；存在 RFC3161 时间戳（证书到期后仍有效）；证书链完整；私钥始终在 HSM 内 | `evidence/release/v<ver>/<ts>/msi/signtool.txt` | 安装包/驱动签名 | 未闭环 |
| RG-12 | 制品仓库与校验和 | `sha256sum` 生成 `SHA256SUMS`；`gh release create v<ver> --verify-tag`，`gh release upload v<ver> <assets>`；发布后 `gh release download v<ver> --dir verify/` 加 `sha256sum -c SHA256SUMS` | Release 绑定不可变 tag、资产齐全（ART-01…ART-09）、下载回读后校验和与签名全部通过；**已上架版本禁止 `--clobber` 覆盖** | `evidence/release/v<ver>/<ts>/repo/release.json` | cosign | 未闭环 |
| RG-13 | 变更日志与回滚包 | `CHANGELOG.md` 的 `## [v<ver>]` 段落；`serverfw-rollback-<prev>.tar.gz` 打包前版本全资产加 `ROLLBACK.md` 加 `verify.sh`/`verify.ps1` | 变更日志覆盖安全相关改动与已知限制；回滚包清单与 §5.1 一致，其自身 `SHA256SUMS` 与签名可验证 | `evidence/release/v<ver>/<ts>/changelog/` | 安装包/驱动签名 | 未闭环 |
| RG-14 | 门禁不可豁免（元门禁） | `rg -n 'continue-on-error' .github/workflows/`，另跑 `internal/archtest` 的 `TestNoSuppressedCIGates`（它同时拒绝 `set +e`） | 无任何软化门禁的写法；漏洞类豁免必须有 CISO 签署记录并写明到期版本；**签名、SBOM、provenance 连豁免流程都不开放** | `evidence/release/v<ver>/<ts>/meta/gate-bypass-scan.txt` | provenance | 未闭环 |

### 2.1 阻断阈值（漏洞扫描）

- **阻断（P0）**：`govulncheck` 任一可达漏洞；`grype` 报 Critical/High 且上游已有修复版本；
  命中 CISA KEV；驱动或内核组件命中 MSRC 已修复漏洞。
- **记录（P1）**：High 但无修复版本（须写明缓解措施与到期版本）；Medium 及以下。
- **豁免**：仅限 P1，需 CISO 签署、写明到期版本、写入 `CHANGELOG.md` 的已知限制。
  P0 以及"签名/SBOM/provenance 缺失"不在可豁免范围内。

## 3. CI/CD 阶段落地

现有 `.github/workflows/ci.yml` 已覆盖 P0–P9（每次提交 + 合并前的一部分），**没有发布作业**。
下面的 R1–R8 是本方案要求新增的阶段；未接入前，G4 一律不成立。

| 阶段 | 作业 ID | 触发 | 命令要点 | 失败后果 | 现状 |
| --- | --- | --- | --- | --- | --- |
| 每次提交 | P0–P2 | `push` / `pull_request` | `gofmt -l cmd internal`、`go vet ./...`、`go build ./...`（linux + windows） | 阻断合并 | 已接入 |
| 每次提交 | P3–P4 | 同上 | `go test -race ./...`、`go test ./... -count=1` | 阻断合并 | 已接入 |
| 每次提交 | P5–P6 | 同上 | 语义契约 + L3 矩阵抽样 + 覆盖率 ≥70%/包 | 阻断合并 | 已接入 |
| 每次提交 | P7 | 同上 | 5 个 fuzz 目标各 20s（失败语料上传 artifact） | 阻断合并 | 已接入 |
| 合并前 | R1 安全扫描 | `pull_request` 到 `main` | `govulncheck ./...`、`gitleaks`、`grype`（对源码/SBOM） | 阻断合并（P0 阈值见 §2.1） | **已接入 CI** |
| 合并前 | R2 依赖一致性 | 同上 | `go mod tidy -diff` 必须无输出；`go mod verify`；断言 `go list -m all` 只有本模块，或 `go.sum` 同提交存在 | 阻断合并 | **已接入 CI** |
| 发布 | R3 构建与归档 | tag `v*` | `scripts/release/build.sh`：交叉编译 + `buildvcs` + `build-env.txt` + `meta.json` | 阻断发布 | **已接入 release.yml** |
| 发布 | R4 SBOM | tag | `anchore/sbom-action` 生成源码与逐制品 SBOM（RG-02、RG-03） | 阻断发布 | **已接入 release.yml** |
| 发布 | R5 签名 | tag | `sigstore/cosign-installer` + `scripts/release/sign.sh`（RG-04）；Windows MSI/驱动证据由独立签名 run 提供 | 阻断发布 | **Linux 签名已接入；Windows 待签名环境** |
| 发布 | R6 来源证明 | tag | SLSA generic generator v2.1.0（RG-05），与 R3 的 sha256 绑定 | 阻断发布 | **已接入 release.yml** |
| 发布 | R7 变更日志与回滚包 | tag | `CHANGELOG.md` 段落 + `scripts/release/rollback.sh`（RG-13、§5.1） | 阻断发布 | **已接入（脚本）** |
| 发布 | R8 制品仓库 | tag 校验后 | `gh release create --verify-tag` + 全资产上传（RG-12） | 阻断发布 | **已接入 release.yml** |

发布作业的硬性约束：

1. 所有 `uses:` 必须按 commit SHA 固定（当前 `ci.yml` 用的是 `@v4`/`@v5` 移动标签，属 RG-06 未闭环项）。
2. 发布 job 必须 `permissions: id-token: write`（cosign keyless）且 `contents: write`，
   不得复用 PR 触发的 workflow（防止未合并代码被签名）。
3. 任何 `continue-on-error`、`|| true`、`set +e` 都属于门禁软化，由 RG-14 判失败。

## 4. 失败处置流程（含 resubmit）

### 4.1 状态机

```
DRAFT(tag 已建，未构建)
  → BUILD ──失败──→ REJECTED
  → GATE  ──失败──→ REJECTED
  → SIGN  ──失败──→ REJECTED（证书/attestation 问题先修证书再重来）
  → PUBLISH ─失败──→ REJECTED（仓库问题可幂等重试，见 F8）
  → RELEASED ──发后发现问题──→ YANKED（保留制品与证据，加公告与补丁版本）
```

**不可逆规则**：tag 一旦推送不得移动、不得删除后重建同名 tag；任何修复都必须提升版本号
（`v1.0.0` → `v1.0.1`）。理由：provenance 与签名都绑定 tag 与 commit，移动 tag 会让"验证通过"
的结论指向另一份代码。

### 4.2 分类处置表

| 编号 | 现象（识别方式） | 处置 | 时限 | 允许 resubmit？ | 禁止动作 |
| --- | --- | --- | --- | --- | --- |
| F1 | SBOM 与制品 sha256 不一致（RG-03 的 attestation subject 校验失败） | 视为构建污染：丢弃该 runner 全部产物，从干净 tag 重建 | 立即 | 允许（新 tag） | 手工改 SBOM 里的 digest |
| F2 | `cosign verify-blob` 失败（身份正则不匹配/证书吊销） | 查 Fulcio/Rekor 记录；证书被吊销则吊销版本、轮换签名路径后重建 | 4h | 允许（新 tag） | 用 `--insecure-ignore-tlog` 或自签证书绕过 |
| F3 | 时间戳服务不可达（MSI 签名无 RFC3161） | 换备用 TSA 重签；无时间戳的安装包不得上架 | 4h | 允许（同 tag 仅限未上架草稿） | 发布无时间戳的已签名包 |
| F4 | `slsa-verifier` 校验失败 | 阻断；核对 workflow 路径、tag、commit、`materials` digest | 立即 | 允许（新 tag） | 手写或拼接 provenance，或"用 cosign 签名代替 provenance" |
| F5 | 扫描出 P0 漏洞（RG-07/RG-08） | 阻断发布；有修复版本则升级并重建；无修复则降级功能或延后版本 | 发布前立即；已发布则 24h 内出补丁 | 允许（新 tag） | 用豁免流程放行 P0 |
| F6 | 驱动 attestation 被 Microsoft 拒绝 | 修 INF/签名后重提 CAB，记录每次提交 ID | 1 个工作日 | 允许（同版本重提，需记录） | 改用测试签名发布，或让用户 `testsigning on` |
| F7 | `InfVerif` 报错或 `DriverVer` 未递增 | 修 INF 后重跑 RG-09 | 立即 | 允许 | 手工改日期凑过校验 |
| F8 | 制品上传失败（网络/配额） | 仅对**未上架草稿**幂等重试 `gh release upload` | 2h | 允许（草稿态） | 对已上架版本 `--clobber` 覆盖资产 |
| F9 | 发后发现问题需撤回（F5 晚到、驱动缺陷） | 标记 YANKED：Release 置为 pre-release 或加 `[YANKED]` 标题、公告、保留全部证据、出补丁版本 | 24h | 允许（补丁版本） | 删除 Release 与 SBOM（客户无法自查） |

## 5. 回滚包与升级/回滚验证

### 5.1 回滚包内容（ART-08）

回滚包是"装回上一个已发布版本"的最小完备集合，缺少任何一项都视为不合格：

```
serverfw-rollback-<prev>/
  MANIFEST.json          # prev 版本坐标：tag、commit、构建时间、build-env
  dist/                  # 前版本 ART-01…ART-07 原样（二进制、MSI、sys、cat、inf）
  sig/                   # 每个制品的 .sigstore.json 与 SHA256SUMS
  provenance.intoto.jsonl
  sbom/                  # 前版本 SBOM
  ROLLBACK.md            # 逐步操作说明（Windows / Linux 两套）
  verify.sh / verify.ps1 # 一键校验：sha256sum -c + cosign verify-blob + slsa-verifier
  README.txt             # 与产品内策略回滚的区别（见 §5.6）
```

`MANIFEST.json` 里的每个 sha256 必须与 `sig/` 中的 bundle 一一对应；回滚包自身也要签名
（`cosign sign-blob` 于 tar.gz），否则现场无法确认拿到的回滚包没被替换。

### 5.2 拿到任何制品后的校验（升级前必做）

```bash
sha256sum -c SHA256SUMS
cosign verify-blob --bundle <artifact>.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/crossguard/crossguard/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <artifact>
slsa-verifier verify-artifact <artifact> --provenance provenance.intoto.jsonl \
  --source-uri github.com/crossguard/crossguard --source-tag v<ver>
# Windows 额外一步（OS 加载要求，cosign 不能替代）
signtool verify /pa /v CrossGuard-<ver>.msi
signtool verify /kp /v /c cgcallout.cat cgcallout.sys
```

四条全部通过才能进入安装步骤；任何一条失败按 §4.2 的 F1/F2/F4 处置。

### 5.3 升级步骤（记录证据到 `evidence/release/upgrade/<ts>/`）

1. 采基线：`serverfw --version`、`nft list ruleset`（Linux）或 `netsh wfp show filters`
   导出（Windows）、`CG_IOCTL_GET_STATUS`、当前策略指纹、`serverfw preflight -f <导出策略>`。
2. Linux：`systemctl stop serverfw` → 换装新二进制 → `systemctl daemon-reload` →
   `systemctl start serverfw` → `HealthCheck` 无 `stale_timer`。
   Windows：`msiexec /i CrossGuard-<ver>.msi /qn /l*v upgrade.log` → `sc query CgCallout` →
   `netsh wfp show filters file=after.xml`。
3. 采升级后基线，逐项对比：版本字符串、策略指纹、过滤器数量、`Completed + Suppressed` 计数。
4. 跑一次 `serverfw preflight` 与一次 dry-run apply；生产环境按变更窗口执行真实 apply。

### 5.4 回滚步骤

1. 先确认回滚包校验通过（§5.2 全部四条）。
2. 停止数据面写入：Linux `systemctl stop serverfw`；Windows `sc stop CgCallout`。
3. 安装回滚包：Windows 先 `msiexec /x {当前产品码} /qn` 再装 prev 版本（驱动版本号更旧时
   Windows 会拒绝直接覆盖，必须先卸载）；Linux 直接替换二进制并重启服务。
4. 恢复策略：用回滚包内 `dist/` 的 CLI 执行 `serverfw apply --dry-run` 核对，再按 runbook
   重新确认策略；**不要**手工编辑 `rollback.nft`（见 §5.6）。
5. 采回滚后基线并与升级前基线逐项比对；写下 `verdict.json`（每项 pass/fail + 原始计数）。

### 5.5 演练矩阵（每次发布前必须全部通过）

| 编号 | 场景 | 通过判据 |
| --- | --- | --- |
| M1 | prev → 新版升级 | 版本字符串为 `v<ver>+<sha>`；策略指纹与升级前一致；无残留 timer；`HealthCheck` 正常 |
| M2 | 升级中断（MSI 中途失败 / 驱动加载失败） | 系统停在可用状态：旧版本服务仍在或已完整回退；数据面为 fail-closed（不放行全部流量）；错误日志可读 |
| M3 | 新版 → prev 回滚 | 指纹回到 prev 值；过滤器/规则数量回到基线；审计链无断点；`verdict.json` 全 pass |
| M4 | 驱动版本回退（Windows 拒装旧驱动） | 按 `sc stop` → `sc delete` → 安装 prev 驱动的顺序一次成功；装载后 `signtool verify /kp` 通过 |
| M5 | 回滚包被篡改（改一个字节） | `sha256sum -c` 与 `cosign verify-blob` 必须同时失败并中止流程（负向验证，证明校验不是恒真） |

### 5.6 与产品内策略回滚的区别（现场最容易搞混的一点）

- **发布回滚包**（本节）：把**软件版本**换回上一版，操作对象是 MSI/二进制/驱动。
- **产品内策略回滚**（`docs/linux-agent.md`）：`rollback.nft` 由 agent 生成，只做作用域恢复
  （`destroy table inet cg` + 重建），由 `nft-rollback.timer` 到点触发；`snapshot.ruleset.nft`
  只是审计副本，**不可重放**，且源码禁止 `flush ruleset`。
- 因此：版本回滚**不能**代替策略回滚（反之亦然）。现场手册必须明确写"先做策略回滚保住
  管理通道，再决定是否做版本回滚"。

## 6. 与 G4 的映射

`docs/test-plan.md` §7 把 G4 定义为六项，本方案的 RG 编号与之逐项对应；下表是体检结论。

| G4 子项 | 覆盖门禁 | 判定证据 | 现状 | 结论 |
| --- | --- | --- | --- | --- |
| SBOM | RG-02、RG-03 | 源码 SBOM + 逐制品 SBOM + attestation 绑定 | `scripts/release/sbom.sh` 与 release workflow 已接入；尚无真实 tag 运行产物 | **工程就绪，证据未闭环** |
| cosign | RG-04、RG-12 | `.sigstore.json` bundle + verify-blob + 仓库回读 | `scripts/release/sign.sh`（仅 GitHub OIDC keyless）与 release workflow 已接入；尚无真实签名 run | **工程就绪，证据未闭环** |
| provenance | RG-01、RG-05 | `slsa-verifier` 通过 + `vcs.revision` 与 tag 一致 | `serverfw version/--version`、SLSA generator、release workflow 已接入；Git 仍无 tag/remote | **工程就绪，证据未闭环** |
| 安装包/驱动签名 | RG-09、RG-10、RG-11、RG-13 | `signtool /pa` + `/kp` + `certutil -urlfetch` + 时间戳 | 仍缺 Windows WDK/WHCP/EV 签名环境；release workflow 要求独立 `windows-evidence` artifact | **不成立（外部签名环境阻断）** |
| 依赖锁定 | RG-06 | `go mod tidy -diff` 空、`go mod verify`、`go list -m all` | CI `supply-chain` job 已断言；workflow `uses:` 已按 commit SHA 固定；仍为零第三方依赖 | **CI 已接入，待运行证据** |
| 漏洞扫描 | RG-07、RG-08 | govulncheck + grype/gitleaks 报告，无 P0 | CI `supply-chain` job 与 release workflow 已接入 | **CI 已接入，待运行证据** |

**G4 总结论：不成立，禁止发布。** 工程侧已补齐版本坐标、构建/SBOM/签名/来源证明/
依赖与漏洞扫描/证据检查器、CI 与 release workflow（见 §10），但六个子项仍没有一份来自
真实 tag 发布运行的可复核归档证据；唯一成立的是"零第三方依赖"这一事实，而它恰好说明
SBOM 必须显式记录标准库与 OS 组件，否则会给客户一个空 SBOM —— 空 SBOM 不是"没有依赖"，
而是"没有证明"。

判定规则（与 §2.1、§4 一致）：

- G4 的六项**全部**为 `已闭环` 才允许 `gh release create`；缺任何一项 → REJECTED。
- 不存在"G4 部分通过先发布"的通道；也不存在对签名/SBOM/provenance 的豁免流程。

## 7. 证据归档与留存

目录与 `docs/test-plan.md` §9 保持一致，只是根目录换成 `evidence/release/`：

```
evidence/release/v<ver>/<yyyyMMddTHHmmssZ>/
  meta.json          # tag、commit sha、workflow run id/URL、runner 镜像、Go/WDK/MSVC 版本、操作者
  build/             # build.log、version.txt（--version 与 go version -m 输出）、build-env.txt
  dist/              # ART-01…ART-07 + SHA256SUMS（逐制品校验和）
  sbom/              # source.spdx.json、source.cdx.json、<artifact>.spdx.json
  sig/               # <artifact>.sigstore.json、attest/<artifact>.json
  provenance.intoto.jsonl
  provenance-windows.intoto.jsonl   # MSI/驱动签名链由独立 Windows builder 生成
  vuln/              # govulncheck.txt、grype.json、gitleaks.json
  deps/              # go mod tidy -diff / verify / list 的输出、go.mod、go.sum（若有）
  driver/            # build.log、infverif.txt、cgcallout.cat、sign/（提交 ID + 校验输出）
  msi/               # signtool.txt、cert-chain.txt
  repo/              # release.json、verify/（回读后的 SHA256SUMS 与校验结果）
  upgrade/           # M1–M5 演练的基线快照与 verdict.json
  fi/                # FI-01…FI-08 实验卡的 meta.json、timeline.log、before/after、verdict.json
```

- `meta.json` 必须含 workflow run 的 URL；只写"本地通过"不算证据。
- `fi/` 由 `docs/failure-injection.md` 的 8 张卡生成；缺 `fi/` 即视为本次发布未做失效注入
  （该要求在 G2 上同样构成阻断，见 `docs/test-plan.md` §8 第 8 条）。
- 留存期：与该版本支持期一致（EOL 后再保留 3 年）；签名 bundle、provenance、SBOM 永久保留。
- 访问控制：证据仓库只读存档（对象存储开启 versioning + object lock），发布负责人无删除权限。
- 客户可获取部分：`SHA256SUMS`、`.sigstore.json`、`provenance.intoto.jsonl`、`sbom/`、
  `CHANGELOG.md` 随 Release 一起公开，使客户能独立复核。

## 8. 体检结论：当前禁止发布

### 8.1 阻断项（按修复成本排序）

| 编号 | 阻断项 | 事实/证据 | 修复归属 |
| --- | --- | --- | --- |
| RB-1 | 制品无法自证版本与提交 | **已修复**：`version/commit/buildDate` 变量、`version`/`--version` 子命令；release 构建注入并校验 `go version -m` | 代码 + release workflow |
| RB-2 | 构建不可追溯 | 工作区有 `.git`，但仍无 tag/remote；version 注入已就绪，真正的 `vcs.revision` 必须由 tag 构建产生 | 仓库/流程（打 tag） |
| RB-3 | 无发布流水线 | **已接入**：`.github/workflows/release.yml` 覆盖 build/SBOM/cosign/SLSA/vuln/gate/publish；tag push 缺 `windows_run_id` 会在 gate 失败 | CI（证据待跑） |
| RB-4 | 无制品打包 | `CHANGELOG.md`、`scripts/release/build.sh`、`dist/` 归档已补；仍无 MSI/WiX 工程 | 工程化（Windows 签名环境） |
| RB-5 | 驱动无签名链 | 仓库无 `.sys`/`.cat`，CI 不构建驱动，无 Partner Center attestation 记录；INF 有 `CatalogFile = cgcallout.cat` 但该 catalog 不存在 | WDK + Partner Center |
| RB-6 | 无漏洞扫描 | **已接入**：CI `supply-chain` 与 release workflow 的 govulncheck/gitleaks/grype | CI（证据待跑） |
| RB-7 | 依赖锁定未进 CI | **已接入**：`go mod tidy -diff`、`go mod verify`、零依赖/go.sum 断言；`uses:` 已按 SHA 固定；本地 Go 版本由 build-env 记录，发布以 CI 为准 | CI（R2） |

### 8.2 关于"零第三方依赖"的正确表述

对外只能说："本版本 Go 模块无第三方依赖（`go list -m all` 仅本模块），驱动仅链接 OS 提供的
WDF/KMDF 1.15 与 ntoskrnl 导出。"**不能说**"因此不需要 SBOM"：SBOM 仍必须生成，并显式记录
Go 标准库版本、WDF 版本（INF 中 `KmdfLibraryVersion = 1.15`）与驱动所依赖的 OS 组件，
否则客户无法做 CVE 比对。

### 8.3 结论

- **G4 证据不成立（0/6 子项闭环），发布禁止；工程流水线见 §10。** 与
  `docs/test-plan.md` §7 的 G4 结论一致。
- 阻断项全部可修，但 RB-2/RB-5 依赖外部条件（真实 git 仓库、WDK 构建机、Partner Center 账号、
  EV/HSM 签名通道），不能在当前交付机内闭环 —— 因此本报告口径为"方案已就绪，门禁未通过"，
  不允许任何形式的"先发布后补"。

## 9. 落地顺序（建议）

1. **RB-1**：给 CLI 加 `--version`（`-X main.version` / `-X main.commit` 注入），并把期望字符串
   写进 CLI 测试；这是后面所有证据的锚点。
2. **RB-7 + R2**：固定 `toolchain`、`uses:` 换 SHA、CI 加 `go mod tidy -diff` / `go mod verify`
   断言 —— 成本最低、收益最高（防止依赖被悄悄引入）。
3. **RB-6 + R1**：接 `govulncheck` 与 `gitleaks`，先让"扫描存在"，再谈阈值。
4. **RB-3 + R3/R4**：新建 `release.yml`（tag 触发、`id-token: write`），先产出未签名 `dist/` 与
   SBOM，跑通归档。
5. **R5/R6**：cosign keyless + SLSA 生成器 + `verify-blob`/`slsa-verifier` 自校验（门禁自证）。
6. **RB-4 + RB-5**：WiX 打包 + WDK 构建 + `InfVerif` + Partner Center attestation + EV 签名；
   这一步最长，需提前申请证书与账号。
7. **R7/R8 + §5 演练**：回滚包、M1–M5 演练、`gh release create --verify-tag` 首跑；首跑成功后
   把第 2 节 14 行的状态改为 `已闭环` 并附证据链接，G4 才能翻绿。

前 3 步（RB-1、RB-7/R2、RB-6/R1）全部在仓库内可完成，且能给后续门禁提供可信锚点；
需要我现在就把这三步落地（含 `release.yml` 骨架与对应 archtest）吗？

## 10. 工程实现状态（2026-12-09）

本节记录"把 G4 从文档变成可执行流水线"这一轮的实际落点。它不改变第 2 节任何
RG 行的状态：**只有真实 tag 发布产生的 evidence 目录通过 release-check 和
verify.sh，RG 行才允许改成"已闭环"**。

| 能力 | 落点 | 状态 |
| --- | --- | --- |
| 版本坐标 RG-01 | `serverfw version` / `--version`，build.sh 注入 version/commit/buildDate，构建后校验 `go version -m` | 代码完成 |
| 可复现构建 R3 | `scripts/release/build.sh`：三目标交叉编译、`-trimpath -buildvcs=true`、`SHA256SUMS`、`meta.json`、`build-env.txt` | 代码完成 |
| SBOM RG-02/03 | `scripts/release/sbom.sh` + release workflow 的 `anchore/sbom-action` | 流水线就绪，待真实运行 |
| cosign RG-04 | `scripts/release/sign.sh`：仅 GitHub OIDC keyless；逐制品 `sign-blob` + SPDX `attest-blob`，并立即 `verify-blob` | 流水线就绪，待真实签名 |
| provenance RG-05 | release workflow 调用 SLSA generic generator v2.1.0，按 build 的 sha256 生成 provenance | 流水线就绪，待真实 tag |
| 依赖锁定 RG-06 | CI `supply-chain` job：`go mod tidy -diff`、`go mod verify`、零依赖/ go.sum 断言；所有 `uses:` 按 commit SHA 固定 | 已接入 CI |
| 漏洞扫描 RG-07/08 | CI 与 release workflow：govulncheck、gitleaks、grype（fail-on high） | 已接入，待运行报告 |
| 安装包/驱动签名 RG-09/10/11/13 | release workflow 要求独立 `windows-evidence` artifact（MSI、sys、cat、inf、signtool、InfVerif、changelog、`provenance-windows.intoto.jsonl`）；回滚包由 `scripts/release/rollback.sh` 单独产出 | **仍缺 Windows WDK/WHCP/EV 环境** |
| 证据门禁 | `serverfw release-check -dir`：结构校验 + provenance subject 与 SHA256SUMS 绑定；`scripts/release/verify.sh`：cosign/slsa-verifier 密码学校验 | 代码完成 |
| 回滚包 RG-13 | `scripts/release/rollback.sh`：打包前版本 dist/sig/sbom/provenance，生成 MANIFEST/ROLLBACK/verify.sh，并签名 tar.gz | 脚本完成 |

### 8.1 本地可验证与不可验证

可验证（不需要网络/签名身份）：

    go test ./...
    go run ./cmd/serverfw release-check -dir <evidence>   # 缺少证据时返回非零
    go run ./cmd/serverfw version

不可在本机验证（必须外部身份/主机）：

- GitHub OIDC keyless cosign 与 SLSA provenance（需要真实仓库 tag 与 Actions run）；
- Microsoft WHCP / EV/HSM 的 MSI 与 cgcallout.cat 签名；
- Windows WDK 目标机上的驱动构建、InfVerif、Driver Verifier。

### 8.2 为什么不能直接把 RG 行改成"已闭环"

当前仓库仍无 tag、无 remote；本机没有 OIDC、cosign 密钥、Windows WDK、EV 证书。
把状态改成"已闭环"会违反本文件开头的三条不可协商规则，也会让
`TestReleaseGatesAreBlocking` 变成一张漂亮的空头支票。正确做法是：

1. 在真实仓库打不可变 tag；
2. 运行 release workflow，产出六个子项的 evidence；
3. `serverfw release-check` 与 `scripts/release/verify.sh` 均通过；
4. 才把对应 RG 行的状态改成"已闭环"，并把 evidence 归档。

在此之前，G4 的准确表述是：**工程就绪、证据阻断、禁止发布**。
