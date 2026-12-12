# ZProxy 发布与升级运维手册

本文档说明 ZProxy 的发布签名密钥管理、密钥轮换、正式发布流水线、Agent 灰度升级顺序以及异常回滚流程。

---

## 1. 签名密钥生成与保管

ZProxy 使用 **Ed25519** 对 Agent 发布清单（`manifest.json`）签名，产物与 `manifest.json.sig` 一并随主控分发。

### 生成密钥对
在安全离线环境或受信任发布机上执行（不要在代码仓库目录中保存私钥）：

```bash
go run ./cmd/zproxy-release keygen
```

输出示例：
```
PUBLIC_KEY=<base64-32-byte-pubkey>
PRIVATE_KEY=<base64-32-byte-seed>
```

### 保管规范
- **私钥**：写入独立受保护文件（权限 `0600`），例如 `~/.config/zproxy-release/release.key` 或密码管理器 / KMS，**严禁提交进 Git 仓库、严禁出现在 CLI 参数或 CI 日志中**。
- **公钥**：可公开，构建主控与 Agent 时通过 `-ldflags "-X zproxy/internal/release.PublicKeys=<pub1>[,<pub2>]"` 注入。
- **Fail-Closed 策略**：非 `dev` 正式构建若未注入公钥，主控与 Agent 均会默认拒绝执行无签名升级。

---

## 2. 密钥轮换流程（双公钥过渡一个版本周期）

需要更换发布私钥（如定期轮换或怀疑泄露）时，遵循**两阶段双公钥过渡**，避免现网 Agent 无法验签新版本：

1. **生成新密钥对** `(PUB_NEW, PRIV_NEW)`。
2. **过渡版本（`vX.Y.0`）**：
   - 构建时同时注入新旧两把公钥：
     ```bash
     export ZPROXY_RELEASE_PUBLIC_KEYS="${PUB_OLD},${PUB_NEW}"
     ```
   - 仍使用旧私钥 `PRIV_OLD` 对 `vX.Y.0` 签名（确保运行旧版本的 Agent 可验证并升级到 `vX.Y.0`）。
   - 将现网所有节点升级至 `vX.Y.0`（升级后所有节点均同时信任 `PUB_OLD` 与 `PUB_NEW`）。
3. **切换版本（`vX.(Y+1).0`）**：
   - 构建时仅注入新公钥 `ZPROXY_RELEASE_PUBLIC_KEYS="${PUB_NEW}"`。
   - 使用新私钥 `PRIV_NEW` 对 `vX.(Y+1).0` 签名。
   - 现网 `vX.Y.0` 节点均信任 `PUB_NEW`，可无缝升级至 `vX.(Y+1).0`，完成旧密钥淘汰。

---

## 3. 发布步骤

所有编译、签名与镜像打包均通过 `scripts/release/release.sh` 在构建容器内完成：

### 3.1 预演（Dry-Run，不签名、不构建镜像）
```bash
scripts/release/release.sh 1.0.0 --dry-run
```
或构建 `dev` 开发包（同样不签名并打印醒目警告）：
```bash
scripts/release/release.sh dev --dry-run
```

### 3.2 正式发布
```bash
export ZPROXY_RELEASE_PUBLIC_KEYS="<PUB_CURRENT>"
export ZPROXY_RELEASE_KEY_FILE="/secure/path/release.key"

scripts/release/release.sh 1.0.0
```

脚本执行以下 5 个步骤：
1. 同步源码至构建机；
2. 交叉编译 `zproxy-master` 与 `zproxy-agent`（`linux/amd64`、`linux/arm64`），注入版本号（自动去除前导 `v`）、Commit、BuildTime 与受信任公钥，生成 `manifest.json`；
3. 将 `ZPROXY_RELEASE_KEY_FILE` 内容通过加密管道写入远端 `0600` 临时文件完成 `manifest.json.sig` 签名与验签（同时校验二进制 SHA-256），并立即删除临时私钥文件；
4. 在 `dist/1.0.0/` 生成 `SHA256SUMS`；
5. 构建 D2 镜像 `zproxy:1.0.0`，并将已签名的 `zproxy-agent-linux-{amd64,arm64}`、`manifest.json`、`manifest.json.sig` 打包进镜像的 `/usr/share/zproxy/dl/agent/1.0.0/`。

---

## 4. 升级主控与 Agent 的推荐顺序（先金丝雀）

1. **先升级主控**：
   - 备份当前 SQLite 数据库（或通过面板手动触发一次备份）。
   - 拉取/部署新镜像 `zproxy:<version>` 并重启主控容器；确认 `/healthz` 返回 `{"ok":true}`、`GET /api/agent-releases` 显示新版本且 `signed: true`。
2. **单节点金丝雀升级**：
   - 选取一台非核心或低流量节点，执行单节点升级：`POST /api/nodes/{canary_id}/upgrade` `{"version": "<version>"}`。
   - 观察 5 分钟（覆盖 Agent 自动确认窗口）：确认节点状态为 `online: true`、`agent_version` 已更新、`upgrade_state == "succeeded"`、入站流量/转发健康检查与监控曲线正常。
3. **分批全量升级**：
   - 使用批量升级接口 `POST /api/nodes/upgrade` `{"node_ids": [...], "version": "<version>"}`（主控内置最多 2 并发，任一节点失败会自动停止后续节点）。

---

## 5. 回滚方式

### 5.1 Agent 自动回滚（无需人工介入）
- **切换前失败**：新进程 60 秒内未就绪（未连上主控或 `config.apply` 失败）或提前退出，旧进程自动杀掉新进程并保留原二进制继续服务，上报 `failed`。
- **切换后 5 分钟内崩溃**：systemd（`ExecStartPre`）或 OpenRC（`start_pre`）执行 `zproxy-agent -check-rollback`，发现 `<data_dir>/upgrade/state.json` 仍处于 `unconfirmed` 且在 5 分钟窗口内，自动将 `/usr/local/bin/zproxy-agent.prev` 原子换回并重启旧版本，重连主控后上报 `rolled_back`。

### 5.2 Agent 手动回滚
若新版本超过 5 分钟后才发现业务异常，可在主控上直接下发旧版本号触发平滑降级，或在目标节点本机执行：
```bash
mv /usr/local/bin/zproxy-agent.prev /usr/local/bin/zproxy-agent
systemctl restart zproxy-agent   # Alpine/OpenRC: rc-service zproxy-agent restart
```

### 5.3 主控回滚
1. 停止当前主控容器；
2. 如新版本包含不可逆迁移，先从升级前备份恢复 `zproxy.db`；
3. 将镜像标签切回旧版本 `zproxy:<prev_version>` 并启动。

---

## 6. GitHub Actions 双线独立发布（主控与 Agent 独立版本）

ZProxy 采用 **主控（Master）与 Agent 两条独立发布线**（首个版本均为 `0.0.1`）：
- **仅更新 Agent**：推 `agent-v<semver>` 标签 → 发布 GitHub Release → 已部署的主控无需换镜像，每 6 小时自动（或在面板点击「检查更新」）拉取并验签新版本，直接一键灰度升级各节点。
- **仅更新主控**：推 `master-v<semver>` 标签 → 构建多架构 Docker 镜像（自动拉取并验签 `deploy/AGENT_VERSION` 指定的 Agent Release 内置进镜像）→ 推送到 Docker Hub，现网节点 Agent 不受影响。

仓库三个工作流（位于 `.github/workflows/`）：
- **`ci.yml`**：推送 `main` 或发起 PR 时执行 `go vet ./...`、`CGO_ENABLED=1 go test -race -count=1 ./...` 与前端 `npm ci && npm run build`（不接触任何 Secrets，兼容公开仓库 fork PR）。
- **`release.yml`**：仅由 `agent-v*` 标签触发，交叉编译 `zproxy-agent-linux-{amd64,arm64}`，生成带 `protocol_version` / `min_master_version` 的 `manifest.json`，使用 Ed25519 私钥签名并验签（fail-closed），附 `SHA256SUMS` 创建 GitHub Release。
- **`docker.yml`**：由 `main` 分支（`edge` / `sha-<短哈希>`）或 `master-v*` 标签（`<semver>` / `<主.次>` / `latest`）触发，构建并推送 `linux/amd64,linux/arm64` 多架构主控镜像到 Docker Hub。

### 6.1 需要在 GitHub 仓库配置的 Secrets 与 Variables

在仓库 **Settings → Secrets and variables → Actions** 中配置：

| 类型 | 名称 | 是否必填 | 说明 |
|---|---|---|---|
| **Secret** | `DOCKERHUB_USERNAME` | 推送主控镜像必填 | Docker Hub 用户名 |
| **Secret** | `DOCKERHUB_TOKEN` | 推送主控镜像必填 | Docker Hub Access Token（建议仅授予 Read & Write 权限） |
| **Secret** | `ZPROXY_RELEASE_PRIVATE_KEY` | `agent-v*` 发布必填 | Ed25519 发布私钥（base64，与 §1 `keygen` 输出的 `PRIVATE_KEY` 一致）；`agent-v*` 未配置时直接失败（fail-closed） |
| **Variable** | `ZPROXY_RELEASE_PUBLIC_KEYS` | 正式发布必填 | Ed25519 发布公钥（逗号分隔，注入主控与 Agent 用于验签；密钥轮换期填 `PUB_OLD,PUB_NEW`） |
| **Variable** | `DOCKERHUB_IMAGE` | 可选 | 自定义目标镜像名（如 `myorg/zproxy`）；未设置时默认使用 `<DOCKERHUB_USERNAME>/zproxy` |

### 6.2 两条发布线的标签与版本规则

| 发布线 | Git 标签 | 产物与标签 | 内置 Agent / 签名策略 |
|---|---|---|---|
| **Agent 发布** | `agent-v1.0.0` | GitHub Release（`make_latest: false`，含 `zproxy-agent-linux-{amd64,arm64}`、`manifest.json`、`manifest.json.sig`、`SHA256SUMS`），`buildinfo.Version=1.0.0` | 强制 Ed25519 签名并验签（fail-closed） |
| **主控发布** | `master-v1.0.0` | Docker Hub 标签 `1.0.0`、`1.0`、`1`、`latest` 及 GitHub Release（`Latest`，预发布标签不更新 `latest`），`buildinfo.Version=1.0.0` | 从 GitHub Release 下载 `agent-v$(cat deploy/AGENT_VERSION)` 并校验 Ed25519 签名与二进制 SHA-256；**失败直接终止构建** |
| **开发预览** | `push` 到 `main` | Docker Hub 标签 `edge`、`sha-<7位短哈希>`，`buildinfo.Version=edge-<短哈希>` | 优先下载 `agent-v$(cat deploy/AGENT_VERSION)` 并校验 SHA-256，Release 不存在时打印警告并退回源码编译 |

### 6.3 发布步骤与 `deploy/AGENT_VERSION` 更新时机

1. **发布 Agent 新版本**（首次发布或仅更新 Agent 时）：
   ```bash
   git tag -a agent-v1.0.0 -m "Agent v1.0.0"
   git push origin agent-v1.0.0
   ```
   等待 `Release (Agent)` 工作流完成并确认 GitHub Release 产物齐全。
2. **何时更新 `deploy/AGENT_VERSION`**：
   - 仅当希望**新部署的主控镜像默认内置**该 Agent 版本时，将仓库中的 `deploy/AGENT_VERSION` 改为新版本号（如 `1.0.1`）并提交到 `main`；
   - **必须先确保对应 `agent-v<ver>` GitHub Release 已成功发布**，再打 `master-v*` 标签（否则 `master-v*` 构建会按 fail-closed 规则失败）。
3. **发布主控新版本**：
   ```bash
   git tag -a master-v1.0.0 -m "Master v1.0.0"
   git push origin master-v1.0.0
   ```
   等待 `Docker (Master)` 工作流完成，确认 Docker Hub 上已出现 `1.0.0`、`1.0`、`1`、`latest` 多架构镜像。
4. 按 §4 金丝雀顺序升级主控或节点 Agent。
