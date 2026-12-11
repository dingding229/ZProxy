# ZProxy v1.0.0 发布就绪审查报告

- **审查范围**：`.wt/w10` 最新 `int19`（只读审查，未修改任何源码、未接触私钥）
- **核心场景**：从 `Master 0.0.18 / 0.0.19`、`Agent 0.0.15 / 0.0.16` 升级并正式发布 `Master 1.0.0` / `Agent 1.0.0`
- **总体结论**：
  - **版本比较与通信兼容**：`release.IsNewer`、`CheckCompatibility`、`wire.ProtocolVersion=1` 与 `00043`–`00046` 迁移均无硬编码 `0.0.x`，`0.0.18/0.0.19 → 1.0.0` 与 `Agent 0.0.15/0.0.16 → 1.0.0` 路径**核心逻辑畅通**。
  - **发版阻塞项（必须先改再打 Tag）**：`deploy/AGENT_VERSION` 仍为 `0.0.15`；`CHANGELOG.md` 仍为 `## [0.0.19] - 待发布` 且含未填写的 `TODO`（会直接导致 `docker.yml` 自动抓取 Release Notes 失败）。

---

## 一、总览与严重度分布

| 严重度 | 数量 | 核心摘要 |
|---|---:|---|
| **P0（发版前必改）** | 2 | `deploy/AGENT_VERSION` 仍为 `0.0.15`；`CHANGELOG.md` 标题/版本号仍为 `0.0.19`/`0.0.16` 且安全小节含 `TODO` |
| **P1（高：影响发版产物或升级链路）** | 4 | GitHub Release「Latest」被 `agent-v*` 抢占而非 `master-v*`；`Dockerfile` 下载内置 Agent 未校验二进制 SHA-256；`releasesync` 未跳过 `prerelease` 且 `parseSemver` 忽略预发布后缀；`install-agent.sh` 未剥离 `--version v1.0.0` 前缀 `v` |
| **P2（中：脚本/流程/体验隐患）** | 5 | `releasesync` 拉取 GitHub Releases 仅 `per_page=20`；`scripts/release/release.sh` 与 CI 版本前缀规范不一致且未注入 Commit/BuildTime；Docker Hub 未发布主版本 tag（`1`）；`UpdateNoticeDialog` 对 `dev` 显示 `vdev` |
| **P3（低：文档示例与版本号整理）** | 3 | `docker-compose.yml` / `DEPLOY.md` / `RELEASE.md` / `cmd/zproxy-release` 仍以 `0.0.1` 作固定版本示例；`web/package.json` 版本号仍为 `0.1.0` |

---

## 二、逐项审查发现

### 1. 版本工具链（`internal/release` / `buildinfo` / `updatecheck` / `releasesync` / Agent / 前端）

> **正向确认**：
> - `internal/release/release.go:178-223`：`parseSemver` 按 `[3]int{major, minor, patch}` 逐位比较，`IsNewer("1.0.0", "0.0.19") == true`、`IsNewer("1.0.0", "0.0.16") == true`，无任何 `0.0.x` 硬编码。
> - `internal/release/release.go:158-175`：`CheckCompatibility` 同时校验 `ProtocolVersion`（当前保持 `1`）与 `MinMasterVersion`，未对主版本号做 `0` 限定。
> - 前端 `web/src/api/types/nodes.ts:162-166` 直接信任后端计算好的 `node.upgrade_available`，无前端重复版本比较逻辑。

#### [P1-1] `releasesync` 未过滤 `prerelease`，且 `parseSemver` 剥离 `-rc.1` 导致预发布无法升正式版
- **文件:行号**：`internal/master/releasesync/sync.go:381-395`；`internal/release/release.go:205-210`
- **问题**：
  1. `updatecheck.go:338` 正确跳过了 `if item.Draft || item.Prerelease`，但 `releasesync/sync.go:381-395` 的结构体未解码 `prerelease` 字段、也未跳过 `Prerelease == true` 的 Agent Release。
  2. `release.go:207-209` 的 `parseSemver` 直接截断 `-` 之后的内容（`1.0.0-rc.1` 解析为 `[1, 0, 0]`），因此 `IsNewer("1.0.0", "1.0.0-rc.1")` 返回 **`false`**！
- **后果**：若发 `1.0.0` 前曾发过 `agent-v1.0.0-rc.1`（或未来发 `1.1.0-rc.1`），生产主控会自动把 RC 版当作正式版拉下来；且已升到 `1.0.0-rc.1` 的主控/节点永远收不到 `1.0.0` 正式版更新提示。
- **修法**：
  1. `releasesync/sync.go:381-395` 补 `Prerelease bool` 并在 `r.Draft || r.Prerelease` 时 `continue`；
  2. `release.go:parseSemver` 保留 `hasPrerelease bool`（或解析预发布段），当三段数字相等时，正式版（无预发布后缀）严格大于预发布版（`IsNewer("1.0.0", "1.0.0-rc.1") == true`）。

#### [P2-1] `releasesync` 拉取 GitHub Releases 仅请求 `per_page=20`，可能漏掉最新 Agent 版本
- **文件:行号**：`internal/master/releasesync/sync.go:368`（对比 `internal/master/updatecheck/updatecheck.go:36` 为 `per_page=30`）
- **问题**：GitHub Releases 列表将 `master-v*` 与 `agent-v*` 混排返回（目前仓库已有 30+ 个 Release）。`releasesync` 仅拉前 20 条。
- **后果**：若 `1.0.0` 之后主控连续发布多个仅改前端/后端的补丁版本（`master-v1.0.1`…`master-v1.0.20`）而 Agent 未发版，新部署或重装的主控在 `CheckNow` 时将看不到被挤出前 20 条的 `agent-v1.0.0`。
- **修法**：将 `releasesync/sync.go:368` 与 `updatecheck.go:36` 统一提高到 `per_page=50`（或 `per_page=100`）。

#### [P2-2] `UpdateNoticeDialog` 在开发态或已带 `v` 前缀时显示异常（`vdev` / `vv1.0.0`）
- **文件:行号**：`web/src/components/UpdateNoticeDialog.tsx:72, 128`；`web/src/components/settings/AboutSection.tsx:23, 40`
- **问题**：`UpdateNoticeDialog` 硬编码了前缀 `v`（``v${status.current_version || 'dev'}``），当 `current_version` 为 `dev` 时显示 `vdev`；而 `AboutSection` 直接显示原始 `meta.version`（若通过 `scripts/release/release.sh v1.0.0` 构建则带 `v`，若通过 CI 构建则不带 `v`，两处展示风格不统一）。
- **后果**：界面版本号展示出现 `vdev` 或 `1.0.0` / `v1.0.0` 混用。
- **修法**：新增 `fmtVersion(v)` 辅助函数：`dev` 原样返回 `dev`，其余规范化为单 `v` 前缀（避免 `vv` 与 `vdev`）。

---

### 2. 发布流程（`RELEASE.md` / `scripts/` / GitHub Actions / `AGENT_VERSION` / Docker 标签）

#### [P0-1] `deploy/AGENT_VERSION` 仍停留在 `0.0.15`
- **文件:行号**：`deploy/AGENT_VERSION:1`
- **问题**：当前文件内容为 `0.0.15`。
- **后果**：`docker.yml` 在构建 `master-v1.0.0` 时会读取该文件并内置 `agent-v0.0.15`；新部署 `1.0.0` 主控的节点默认安装的仍是旧版 `0.0.15` Agent（缺少 LOG1 上报、PERF2 低内存优化与 systemd 升级自愈修复）。
- **修法**：发布顺序必须严格遵守：先打 `agent-v1.0.0` 并等待 `Release (Agent)` 成功 → 将 `deploy/AGENT_VERSION` 更新为 `1.0.0` 并合入 `main` → 再打 `master-v1.0.0`。

#### [P1-2] GitHub Release 的 `Latest` 标记指向 `agent-v*` 而非 `master-v*`
- **文件:行号**：`.github/workflows/docker.yml:214`；`.github/workflows/release.yml:68-77`
- **问题**：`docker.yml:214` 显式传了 `EXTRA_ARGS=(--latest=false)`，而 `release.yml:68` 使用 `softprops/action-gh-release@v2` 未设置 `make_latest: false`（默认 `true`）。
- **后果**：发完 `agent-v1.0.0` 与 `master-v1.0.0` 后，GitHub 仓库首页右侧「Releases → Latest」展示的是仅有 Agent 二进制的 `Agent v1.0.0`，而不是带完整更新日志的 `Master v1.0.0`。
- **修法**：将 `release.yml` 的 `softprops/action-gh-release@v2` 加上 `make_latest: false`，并在 `docker.yml:214` 对非 prerelease 的 `master-v*` 改为 `--latest=true`（仅 prerelease 用 `--latest=false`）。

#### [P1-3] `deploy/docker/Dockerfile` 下载内置 Agent 二进制时未校验二进制 SHA-256
- **文件:行号**：`deploy/docker/Dockerfile:43-53`；`cmd/zproxy-release/main.go:174-201`
- **问题**：`Dockerfile` 从 GitHub Release 下载 `manifest.json`、`manifest.json.sig` 与两个架构二进制后，仅执行 `zproxy-release verify -manifest ... -sig ... -pub ...`。而 `cmd/zproxy-release/main.go:runVerify` 只校验 `manifest.json` 的 Ed25519 签名，不校验同目录下二进制文件的体积与 SHA-256。
- **后果**：若构建镜像时 GitHub CDN 偶发截断或损坏下载的二进制文件，Docker 构建仍会绿灯通过，把损坏的 Agent 打包进 `zproxy:1.0.0` 镜像，直到用户执行 `install-agent.sh` 或在线升级时才报 SHA-256 不匹配。
- **修法**：为 `zproxy-release verify` 增加 `-dir <release_dir>` 参数（调用 `release.VerifyBinary` 逐个校验 `manifest.Files` 的 size + SHA-256），或在 `Dockerfile:48-53` 中增加 `sha256sum` / `zproxy-release verify -dir "${DEST}"` 校验步骤。

#### [P2-3] `scripts/release/release.sh` 与 CI 版本规范不一致且缺少 Commit / BuildTime 注入
- **文件:行号**：`scripts/release/release.sh:49, 101`；`docs/RELEASE.md:56, 68`
- **问题**：
  1. `docs/RELEASE.md:68` 示例传 `v1.2.0`（带 `v`），而 CI（`release.yml:34`、`docker.yml:58`）统一去掉了 `v`（注入 `1.0.0`）；`release.sh` 直接把 `$VERSION` 写入 `buildinfo.Version`、`manifest.json` 和镜像标签，导致本地发布与 CI 发布的 `manifest.json` 格式和镜像标签不一致（`zproxy:v1.0.0` vs `zproxy:1.0.0`）。
  2. `release.sh:101` 的 `LDFLAGS` 未注入 `buildinfo.Commit` 与 `buildinfo.BuildTime`。
- **后果**：使用本地脚本发布时，「关于 ZProxy」页面构建时间为空、Commit 为 `unknown`，且可能产出带 `v` 的非标准标签。
- **修法**：`release.sh` 统一执行 `VERSION="${VERSION#v}"` 规范化，并在 `LDFLAGS` 中补齐 `Commit` 与 `BuildTime`（与 `release.yml:44-46` 一致），同步更新 `docs/RELEASE.md:56, 68` 示例。

#### [P2-4] Docker Hub 标签未包含主版本浮动标签 `1`（当前仅推 `1.0.0`、`1.0`、`latest`）
- **文件:行号**：`.github/workflows/docker.yml:75-77, 155-157`
- **问题**：`docker.yml` 对 `master-v1.0.0` 会正确生成 `1.0.0`、`1.0`、`latest`（主版本从 `0` 变 `1` 不会出错），但没有生成主版本标签 `1`（semver 1.x 常见约定：`1`、`1.0`、`1.0.0`、`latest`）。
- **后果**：希望跟随 `1.x` 兼容更新但不跨大版本的用户无法写 `dingding229/zproxy:1`（仅影响体验，非故障）。
- **修法**：可选在 `docker.yml:76` 增加 `MAJOR="$(printf '%s' "$BASE_VER" | awk -F. 'NF>=1 && $1+0>=1 {print $1}')"`，当 `MAJOR >= 1` 且非预发布时额外推送 `type=raw,value=${MAJOR}`。

#### v1.0.0 按文档手工发布核对清单（Checklist）
按现有流程从 `main` 发布 `1.0.0` 需要以下手工步骤（顺序不可颠倒）：
1. 补齐 `CHANGELOG.md` 的 `### 安全` 条目（替换 `TODO`），将 `## [0.0.19] - 待发布` 改为 `## [1.0.0] - <日期>`，文中 `0.0.19` / `0.0.16` 全部改为 `1.0.0`，合入 `main`。
2. 确认 GitHub 仓库 Actions 配置齐全：`vars.ZPROXY_RELEASE_PUBLIC_KEYS`、`secrets.ZPROXY_RELEASE_PRIVATE_KEY`、`secrets.DOCKERHUB_USERNAME`、`secrets.DOCKERHUB_TOKEN`。
3. 推送 Agent 标签：`git tag -a agent-v1.0.0 -m "Agent v1.0.0" && git push origin agent-v1.0.0`，等待 `Release (Agent)` 工作流绿灯并核对 GitHub Release 产物（`linux-amd64`/`arm64`、`manifest.json`、`manifest.json.sig`、`SHA256SUMS`）。
4. 将 `deploy/AGENT_VERSION` 改为 `1.0.0` 并提交推送到 `main`。
5. 推送主控标签：`git tag -a master-v1.0.0 -m "Master v1.0.0" && git push origin master-v1.0.0`，等待 `Docker (Master)` 工作流绿灯，核对 Docker Hub 的 `1.0.0` / `1.0` / `latest`（amd64 + arm64）与 GitHub Release 页面。

---

### 3. 安装与升级路径（`install-agent.sh` / Docker Compose / `0.0.18 → 1.0.0` 迁移与兼容）

> **正向确认**：
> - **数据库迁移（`0.0.18 → 1.0.0`）**：新增 4 个迁移 `00043_alert_dedup_index.sql`、`00044_error_logs.sql`、`00045_perf_indexes.sql`、`00046_audit_indexes2.sql`，均为增量建表/索引优化，全部可逆且兼容旧数据，直接从 `0.0.18` 升级 `1.0.0` 无需人工干预。
> - **Agent 双向兼容**：`wire.ProtocolVersion` 保持为 `1`，`Welcome.Capabilities` 为 `omitempty` 新增字段，`TypeLogReport` 经 `CapLogReport` 协商开启；`0.0.15`/`0.0.16` 旧 Agent 可直接连接 `1.0.0` 主控正常工作，之后在面板金丝雀升级到 `1.0.0` 即可。
> - **Compose 兼容性**：`deploy/docker/docker-compose.yml` 与 `entrypoint.sh` 无破坏性环境变量变更；`healthcheck` 的 `start_period: 10s` + 3 次 × 30s 重试足以覆盖大库执行 `00045`–`00046` 重建索引的启动耗时。

#### [P1-4] `install-agent.sh` 传入 `--version v1.0.0` 时未剥离前导 `v` 导致 404
- **文件:行号**：`internal/master/install/install-agent.sh.tmpl:56-64, 245`
- **问题**：脚本直接拼接 `MANIFEST_URL="${MASTER_URL}/dl/agent/${VERSION}/manifest.json"`，而主控 `dl/agent/` 目录存储的是不带 `v` 的目录名（`1.0.0`）。
- **后果**：用户按习惯执行 `--version v1.0.0` 时会直接请求 `/dl/agent/v1.0.0/manifest.json` 返回 HTTP 404 安装失败。
- **修法**：在解析参数后增加规范化：`case "$VERSION" in v[0-9]*) VERSION="${VERSION#v}" ;; esac`。

---

### 4. 文档措辞（`README` / `DEPLOY` / `CHANGELOG` / `RELEASE` / `docker-compose.yml`）

> **正向确认**：`README.md` 与 `docs/DEPLOY.md` 中**没有**「预览版」「0.x 不稳定」「测试版」等劝退措辞（仅保留了对 `edge` 镜像分支的「main 分支开发预览」说明，属于正确表述）。主要待改的是 `CHANGELOG.md` 头部和各文档中的 `0.0.1` 示例版本号。

#### [P0-2] `CHANGELOG.md` 仍为 `## [0.0.19] - 待发布` 且安全小节残留 `TODO`
- **文件:行号**：`CHANGELOG.md:9-11, 52-58`
- **问题**：
  1. 标题为 `## [0.0.19] - 待发布`，正文写 `Master 0.0.19 / Agent 0.0.16`，升级注意写 `0.0.16` / `0.0.19`；
  2. 第 53 行仍有未完成占位符 `- TODO（待本轮可信反代拆分与安全加固修复合入后补充）。`；
  3. `.github/workflows/docker.yml:206` 严格匹配 `## [1.0.0]` 提取 Release Notes。
- **后果**：打 `master-v1.0.0` 标签时，GitHub Release 无法提取正文（退化为单行 `ZProxy Master v1.0.0`），且仓库正式版 `CHANGELOG.md` 留有 `TODO` 与错误版本号。
- **修法**：发版前补齐 `### 安全` 变更说明，将标题改为 `## [1.0.0] - 2026-12-XX`，并将该节内 `0.0.19` / `0.0.16` 统一替换为 `1.0.0`（保留「兼容旧版 Agent `0.0.15` 及更早」的历史说明）。

#### [P3-1] 镜像固定版本与发版命令示例仍使用 `0.0.1`
- **文件:行号**：
  - `deploy/docker/docker-compose.yml:5`（`dingding229/zproxy:0.0.1`）
  - `docs/DEPLOY.md:24`（`dingding229/zproxy:0.0.1`）
  - `docs/RELEASE.md:140-160`（`agent-v0.0.1`、`master-v0.0.1`、`0.0.2`）
  - `cmd/zproxy-release/main.go:80, 84`（帮助文本示例 `0.0.1`）
- **问题**：面向 1.0.0 新用户的示例配置与命令仍以 `0.0.1` 举例（注：`README.md:54`、`CHANGELOG.md:3`、`docs/DEPLOY.md:244`、`docs/RELEASE.md:115` 写「首个版本均为 `0.0.1`」属于历史事实，可保留或改为说明当前已进入 1.x）。
- **后果**：新用户复制示例时容易产生项目仍在极早期 `0.0.1` 的观感。
- **修法**：将上述固定版本与 tag 示例统一更新为 `1.0.0`（升级示例改为 `1.0.1`）。

#### [P3-2] `web/package.json` 版本号仍为 `0.1.0`
- **文件:行号**：`web/package.json:4`
- **问题**：`"version": "0.1.0"`（虽然不参与运行时展示，但会在 `npm run build` 日志中打印 `zproxy-web@0.1.0`）。
- **后果**：构建日志与项目正式版 `1.0.0` 不一致。
- **修法**：发版前顺手改为 `"version": "1.0.0"`（并同步 `web/package-lock.json` 顶部 `version`）。
