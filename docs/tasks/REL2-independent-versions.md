# REL2：主控与 Agent 版本号独立

负责会话：T5　依赖：CI1、F2、REL1　允许修改契约：否（如需改 wire，在报告中提出）

## 目标
主控（Docker 镜像）和 Agent（二进制）各自独立发版、独立升级：
- 只更新 Agent：发 Agent 新版本 → 已部署的主控**不用换镜像**就能拿到新版本并一键升级各节点；
- 只更新主控：换镜像，节点上的 Agent 不受影响。
首个版本：主控 `0.0.1`、Agent `0.0.1`。

## 方案
1. **标签与版本**
   - 主控：git 标签 `master-v<semver>` → Docker Hub 镜像标签 `<semver>`、`<主.次>`、`latest`；`buildinfo.Version` 为 `<semver>`。
   - Agent：git 标签 `agent-v<semver>` → GitHub Release（`zproxy-agent-linux-{amd64,arm64}`、`manifest.json`、`manifest.json.sig`、`SHA256SUMS`），签名 fail-closed。
   - main 分支的 edge 镜像照旧；`v*` 旧标签规则删除（避免误触发）。
   - 仓库根新增 `deploy/AGENT_VERSION`：主控镜像默认内置的 Agent 版本（如 `0.0.1`）。
2. **主控镜像内置 Agent**：构建主控镜像时，从 GitHub Release `agent-v$(cat deploy/AGENT_VERSION)` 下载产物并用公钥验签后放入 `/usr/share/zproxy/dl/agent/<ver>/`，而不是用主控同一份源码重新编译 Agent。Release 不存在时：main 的 edge 构建退回源码编译（警告）；`master-v*` 构建失败。
3. **主控运行时获取 Agent 新版本**（关键，让 Agent 可以单独更新）：
   - 设置项「Agent 发布源」：默认 `https://github.com/dingding229/ZProxy/releases`（GitHub API 列出 `agent-v*` release），可改为自定义 URL 或关闭；可选 HTTP 代理（复用已有出站设置若方便）。
   - 主控定时（默认每 6 小时）+ 手动「检查更新」：发现新版本 → 下载到数据卷 `/var/lib/zproxy/dl/agent/<ver>/` → **用内置公钥验签**，失败则丢弃并记 events。
   - `agentDLDirs` 同时扫描镜像内置目录与数据卷目录；同一版本以数据卷为准。
   - 升级接口与批量升级照旧使用 `/dl/agent/{version}/...`，节点无需改动。
4. **兼容性**：Agent release 的 manifest 增加 `protocol_version`（与 `wire.ProtocolVersion` 一致）与 `min_master_version`（可空）。主控列出版本时标注「不兼容」（协议版本不同或主控版本低于要求），并拒绝对不兼容版本发起升级。若 manifest 结构属于 `internal/release` 而非契约，可直接改；改动需兼容旧 manifest（字段缺失视为兼容）。
5. **UI 所需接口**：`GET /api/agent-releases` 增加来源（内置 / 下载）、兼容性、发布时间；`POST /api/agent-releases/check`（立即检查）；设置读写发布源。写进 `docs/design/rel2-api.md`，UI 由 T3 在 UI-F2 页面补（你不改前端）。
6. **文档**：`docs/RELEASE.md` 改为两条发布线（如何发主控、如何发 Agent、AGENT_VERSION 何时更新）；README 版本说明；CHANGELOG 由 CLEAN1 统一写，这里不写。
7. **测试**：单测（版本比较、兼容性判定、验签失败丢弃、目录合并）；e2e：在测试服务器起一个本地 HTTP 假发布源（容器）提供一个签名正确和一个签名错误的版本 → 主控检查更新 → 只出现正确的 → 对节点升级成功（复用 e2e-f2 的思路，新脚本 `e2e-rel2.sh`，槽位）。actionlint 检查工作流。

## 注意
- 测试用签名密钥在测试服务器临时生成；**不得**使用或读取任何真实发布私钥。
- 不要改 PK1/UI-PK 相关文件（并行进行中）。
