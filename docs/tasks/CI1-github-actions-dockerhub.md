# CI1：GitHub Actions 构建并推送 Docker Hub 镜像

负责会话：T5　依赖：D2、REL1　允许修改契约：否

## 背景
仓库将推送到公开仓库 https://github.com/dingding229/ZProxy （默认分支 main）。
需要用 GitHub Actions 做 CI，并把 D2 单镜像（`deploy/docker/Dockerfile`）推送到 Docker Hub。
GitHub 上的 Actions 不属于「本地编译」，可以在工作流里跑 go/npm；但你本地仍然禁止编译，验证工作流语法请在测试服务器容器里做（如 actionlint 容器）。

## 任务
1. `.github/workflows/ci.yml`：push 到 main 与 pull_request 触发。
   - Go：`go vet ./...`、`go test -race ./...`（需要 CGO），缓存 Go 模块；
   - Web：`npm ci && npm run build`（web/），缓存 npm；
   - 不跑依赖测试服务器的 e2e。
2. `.github/workflows/docker.yml`：
   - 触发：push 到 main（标签 `edge`、`sha-<短哈希>`）、推送 `v*` 标签（`<版本>`、`<主.次>`、`latest`）、手动 workflow_dispatch；
   - 用 docker/setup-qemu、setup-buildx、login-action、metadata-action、build-push-action，平台 `linux/amd64,linux/arm64`，开启 GHA 缓存；
   - 镜像名 `${{ vars.DOCKERHUB_IMAGE || format('{0}/zproxy', secrets.DOCKERHUB_USERNAME) }}`（写法自行确认可用）；
   - 凭据只用 secrets `DOCKERHUB_USERNAME`、`DOCKERHUB_TOKEN`；未配置时工作流应清晰失败或跳过推送，不得泄露；
   - VERSION：标签构建用标签名，main 构建用 `edge-<短哈希>`；
   - 签名：公钥从仓库变量 `ZPROXY_RELEASE_PUBLIC_KEYS` 注入；若配置了 secret `ZPROXY_RELEASE_PRIVATE_KEY`，则对 Agent manifest 签名（私钥只写入 runner 临时 0600 文件、用后删除、不进日志、不进镜像层）。未配置私钥时，标签构建必须失败（fail-closed，与 RELEASE.md 一致），main 的 edge 构建允许不签名但要在日志里警告。
     如需调整 Dockerfile 以支持「在镜像构建中签名」或「构建外签名后再打包」，自行选择最安全的方案（推荐 BuildKit secret mount），并保证 `scripts/release/release.sh` 原有流程不坏。
   - Agent 二进制目前只在镜像构建时交叉编译 amd64/arm64；多平台构建时避免重复编译浪费（可选优化，说明即可）。
3. 可选 `.github/workflows/release.yml`：`v*` 标签时创建 GitHub Release，附带 agent 二进制、manifest 与签名。
4. `.github/dependabot.yml`（gomod、npm、github-actions，每周）。
5. 文档：`docs/RELEASE.md` 增加「GitHub Actions 发布」一节（需要配置的 secrets/variables 清单、打标签发布步骤）；`docs/DEPLOY.md` 与 `deploy/docker/docker-compose.yml` 注释里说明可直接使用 Docker Hub 镜像。README（若无则新建简短 README.md：简介、快速部署、文档链接）。
6. 验证：在测试服务器用 actionlint 容器检查工作流；用 `scripts/dev/ssh.sh` 在服务器上以 `docker buildx build --platform linux/amd64` 构建一次 Dockerfile（只在 /root/docker/ZProxy，镜像名 `zproxy-ci-test`，用完删除）确认改动后可构建。

## 安全要求
- 仓库是公开的：工作流不得使用 `pull_request_target` 运行不受信任代码；fork PR 不得接触 secrets；actions 固定到主版本或提交哈希。
- 不得把任何真实密钥、令牌、`.dev/` 内容写入仓库。

## 验收
- actionlint 无错误；服务器构建成功；文档列出用户需要在 GitHub 配置的全部 secrets/variables。
