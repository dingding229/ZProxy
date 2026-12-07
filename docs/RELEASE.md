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
scripts/release/release.sh v1.2.0 --dry-run
```
或构建 `dev` 开发包（同样不签名并打印醒目警告）：
```bash
scripts/release/release.sh dev --dry-run
```

### 3.2 正式发布
```bash
export ZPROXY_RELEASE_PUBLIC_KEYS="<PUB_CURRENT>"
export ZPROXY_RELEASE_KEY_FILE="/secure/path/release.key"

scripts/release/release.sh v1.2.0
```

脚本执行以下 5 个步骤：
1. 同步源码至构建机；
2. 交叉编译 `zproxy-master` 与 `zproxy-agent`（`linux/amd64`、`linux/arm64`），注入版本号与受信任公钥，生成 `manifest.json`；
3. 将 `ZPROXY_RELEASE_KEY_FILE` 内容通过加密管道写入远端 `0600` 临时文件完成 `manifest.json.sig` 签名与验签，并立即删除临时私钥文件；
4. 在 `dist/v1.2.0/` 生成 `SHA256SUMS`；
5. 构建 D2 镜像 `zproxy:v1.2.0`，并将已签名的 `zproxy-agent-linux-{amd64,arm64}`、`manifest.json`、`manifest.json.sig` 打包进镜像的 `/usr/share/zproxy/dl/agent/v1.2.0/`。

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

## 6. GitHub Actions 自动构建与发布

仓库已配置三个 GitHub Actions 工作流（位于 `.github/workflows/`）：

- **`ci.yml`**：推送 `main` 或发起 PR 时执行 `go vet ./...`、`CGO_ENABLED=1 go test -race -count=1 ./...` 与前端 `npm ci && npm run build`（不接触任何 Secrets，兼容公开仓库 fork PR）。
- **`docker.yml`**：构建并推送多架构（`linux/amd64`、`linux/arm64`）单镜像到 Docker Hub，通过 BuildKit `secret` 挂载在镜像构建期对内置 Agent 清单签名（私钥不进入镜像层、构建参数或日志）。
- **`release.yml`**：推送 `v*` 标签时编译并签名 `zproxy-agent-linux-{amd64,arm64}`、`manifest.json`、`manifest.json.sig` 与 `SHA256SUMS`，自动创建 GitHub Release。

### 6.1 需要在 GitHub 仓库配置的 Secrets 与 Variables

在仓库 **Settings → Secrets and variables → Actions** 中配置：

| 类型 | 名称 | 是否必填 | 说明 |
|---|---|---|---|
| **Secret** | `DOCKERHUB_USERNAME` | 推送镜像必填 | Docker Hub 用户名 |
| **Secret** | `DOCKERHUB_TOKEN` | 推送镜像必填 | Docker Hub Access Token（建议仅授予 Read & Write 权限） |
| **Secret** | `ZPROXY_RELEASE_PRIVATE_KEY` | `v*` 标签发布必填 | Ed25519 发布私钥（base64，与 §1 `keygen` 输出的 `PRIVATE_KEY` 一致）；`main` 的 `edge` 构建未配置时允许不签名并输出告警，**`v*` 标签未配置将直接失败（fail-closed）** |
| **Variable** | `ZPROXY_RELEASE_PUBLIC_KEYS` | `v*` 标签发布必填 | Ed25519 发布公钥（逗号分隔，与 §1 `keygen` 输出的 `PUBLIC_KEY` 一致；密钥轮换期填 `PUB_OLD,PUB_NEW`） |
| **Variable** | `DOCKERHUB_IMAGE` | 可选 | 自定义目标镜像名（如 `myorg/zproxy`）；未设置时默认使用 `<DOCKERHUB_USERNAME>/zproxy` |

### 6.2 镜像标签与版本规则

| 触发事件 | 注入 `VERSION` | 推送的 Docker 标签 | 签名策略 |
|---|---|---|---|
| `push` 到 `main` | `edge-<7位短哈希>` | `edge`、`sha-<7位短哈希>` | 有私钥则签名；无私钥则跳过并告警 |
| `push` 标签 `v1.2.3` | `v1.2.3` | `v1.2.3`、`1.2`、`latest`（预发布标签如 `v1.2.3-rc1` 不更新 `latest`） | **强制签名与验签（fail-closed）** |
| 手动 `workflow_dispatch` | 可选自定义（默认 `edge-<短哈希>`） | 按当前 ref 生成 | 默认仅构建验证（勾选 `push` 才推送） |

### 6.3 打标签发布步骤

1. 确认 `main` 分支 CI（`ci.yml`）全绿，且已在 GitHub 仓库配置好上述 Secrets 与 Variables。
2. 创建并推送版本标签：
   ```bash
   git tag -a v1.0.0 -m "Release v1.0.0"
   git push origin v1.0.0
   ```
3. 在 GitHub Actions 页面确认 `Docker` 与 `Release` 两个工作流均成功完成：
   - Docker Hub 上已出现 `v1.0.0`、`1.0`、`latest` 多架构镜像（`linux/amd64` + `linux/arm64`）；
   - GitHub Releases 页面已生成 `v1.0.0` 发布页并附带已签名的 Agent 二进制、`manifest.json`、`manifest.json.sig` 与 `SHA256SUMS`。
4. 按 §4 金丝雀顺序先升级主控，再灰度升级节点 Agent。
