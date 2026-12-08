# SN1：snell-server 打包进 Agent，Snell 开箱可用

执行者：T3。开始前先读 `AGENTS.md`、`docs/DESIGN.md` §3.3、`internal/agent/snell/`、`internal/master/install/install-agent.sh.tmpl`。

## 背景

Snell 服务端支持早已完成（M6），但前端把 Snell 标为「即将支持」，且只有安装时加 `--with-snell` 才会下载 `snell-server`。
用户要求：**snell-server 直接打包进 Agent 二进制**，装好 Agent 就能建 Snell 入站，不再需要额外参数。

## 任务

1. **构建时获取 snell-server（不入库）**
   - 新增 `scripts/fetch-snell.sh <输出目录>`：下载官方 `snell-server-v5.0.1` 与 `v6.0.0` 的 linux amd64 / aarch64 zip，
     SHA-256 固定为 `install-agent.sh.tmpl` 中现有的 4 个值，校验失败退出非零；解压到
     `internal/agent/snell/bundled/bin/linux_{amd64,arm64}/snell-server-{v5,v6}`。
   - 该 `bin/` 目录加入 `.gitignore`，仓库里不提交任何 Snell 二进制。

2. **go:embed 打包**
   - 新包 `internal/agent/snell/bundled`：按 `GOOS_GOARCH` 分文件 + 构建标签 `snell_bundled` 嵌入对应架构的 v5/v6 二进制；
     未带标签（本地/单测）时 `Available()` 返回 false，不影响现有编译。
   - 暴露：`Available() bool`、`Extract(dir string) (v5, v6 string, err error)`。

3. **Agent 启动时释放并使用**
   - 路径选择：配置里显式填写且存在、可执行的 `snell_server_v5_path` / `snell_server_v6_path` 优先（兼容旧的 `--with-snell` 安装和 e2e 镜像）；
     否则使用内置版本，释放到 `/usr/local/lib/zproxy-agent/snell/<sha256 前 12 位>/`（可由配置项 `snell_extract_dir` 覆盖，默认放在 data_dir 下也可，自行选择并说明）。
   - 释放要原子（写临时文件 → 校验 sha256 → chmod 0755 → rename），已存在且校验一致则跳过；释放失败只记日志，不影响其他协议。
   - 升级后旧目录清理（仅清理本 Agent 释放的、非当前 sha 的目录）。
   - Snell 可用时在 hello 的 Capabilities 中追加 `snell.v1`。**允许**在 `internal/wire/` 新增常量 `CapSnell = "snell.v1"`，不得改动其他契约。

4. **主控**
   - 在不具备 `snell.v1` 能力的在线节点上创建/更新 Snell 入站时，仿照 `outbound_unavailable_on_node` 的方式在响应里返回警告（不拒绝）；前端在入站表单中展示该警告。

5. **构建与发布接入**（构建均带 `-tags snell_bundled`，构建前先运行 `fetch-snell.sh`）
   - `scripts/dev/build.sh`、`.github/workflows/release.yml`、`deploy/docker/Dockerfile` 中如有构建 Agent 的步骤同样处理。
   - CI（`ci.yml`）的普通 `go build/test` 不需要标签，保持不下载。

6. **安装脚本与前端**
   - `install-agent.sh.tmpl`：删除下载 Snell 的逻辑；`--with-snell` 保留为兼容参数，只打印「已内置，无需此参数」；卸载时一并删除释放目录。
   - `web/src/lib/protocols.ts`：`snell.available = true`。
   - `web/src/components/nodes/NodeInstallCard.tsx`：移除「附带 Snell」勾选框。
   - 本任务只改上述前端文件；`CreateNodeDialog.tsx`、设置页由 T2 同时在改，不要碰。

7. **测试**
   - `bundled` 包：释放、sha 校验、重复释放跳过、损坏文件重新释放的单元测试（用带标签的构建在测试服务器跑）。
   - e2e：`scripts/dev/e2e-m6.sh` 改为**不再预装** snell-server、不写 `snell_server_v*_path`，Agent 用带标签构建，验证 v5/v6 入站真实连通。
   - 回归：`scripts/dev/regress.sh m6 pk3 td1 ui` 全部 PASS；`go vet ./...`、`CGO_ENABLED=1 go test -race ./internal/agent/...` 通过；`web.sh run lint` 与 `run build` 通过。

8. **文档**：`README.md`、`docs/DEPLOY.md`、`CHANGELOG.md`（Unreleased）、`docs/DESIGN.md` §3.3 更新为「snell-server 已内置于 Agent」。

## 约束

- 只用测试服务器构建/测试（`scripts/dev/*.sh`），本地禁止编译；不得 commit。
- 不改 `go.mod` 依赖。
- 交付报告按 `AGENTS.md` 格式，并写明：Agent 二进制体积变化（amd64/arm64，打包前后）。
