# 任务单 F2：Agent 一键升级（签名校验 + 平滑切换 + 失败回滚）

背景：`docs/design/forward-merge.md`。参考 Forward-Go 的这些文件（clone 到 `/tmp` 阅读，不复制）：
- `backend/internal/seal/`（ed25519 签名）；
- `backend/internal/agent/upgrade.go`；
- `backend/internal/panel/upgrade.go`、`distribution.go`。

规则：
- 契约里已经有 `wire.Upgrade{Version, URL, SHA256}` 和 `UpgradeResult`。如果需要增加签名字段，**先在报告里提出具体字段**，由 Claude 修改 wire.go。本任务可以先在 `Upgrade` 里约定 `URL` 指向一个签名清单（见 §1），这样就不用改 wire。
- **不改 `web/`。** 迁移编号用当时下一个空闲编号。

## 1. 发布物与签名
- **发布清单** `manifest.json`：`{version, created_at, files: {"linux-amd64": {url, sha256, size}, "linux-arm64": {...}}}`，再加一个 `manifest.json.sig`（ed25519 对清单原文的签名，base64）。
- **签名工具** `cmd/zproxy-release`（开发者本地使用）：
  - `keygen` 生成密钥对；
  - `sign` 对清单签名；
  - `verify` 校验签名。
  - 私钥只从文件或环境变量读取，**不得提交进仓库**；测试用的密钥在测试代码里现场生成。
- **公钥信任**：
  - Agent 编译时用 `-ldflags -X` 注入受信任的公钥列表（逗号分隔，用于密钥轮换）；
  - 主控同样内置这份公钥列表，用来在下发前预先校验；
  - 没有注入公钥时（开发构建），只接受主控本地分发的、sha256 匹配的文件，并在日志里警告「未启用签名校验」。
- **分发**：主控在 `/dl/agent/<version>/` 提供 `manifest.json`、`.sig` 和二进制。D2 镜像构建时把当前版本的 Agent 二进制和清单放进镜像。Agent 只从主控下载，不依赖 GitHub。

## 2. 升级流程（Agent）
1. 收到 `upgrade` 消息后下载清单和签名 → 校验签名 → 下载本机架构的二进制 → 校验 sha256 和大小 → 写到 `<data_dir>/upgrade/zproxy-agent.new`（0755）。
2. 用 `zproxy-agent.new -version` 自检：能运行，且版本号一致。
3. **平滑切换**（关键要求：升级期间不拒绝新连接，已有连接不被强行切断）：
   - 当前进程把所有监听 socket 的 fd（入站、转发的 TCP 和 UDP 监听）通过 `os/exec` 的 `ExtraFiles` 传给新进程，同时通过环境变量传递 fd 和 tag 的对应关系；
   - 新进程用这些 fd 直接接管监听，不重新 bind；
   - 新进程连上主控、应用配置成功后，通过管道通知旧进程；
   - 旧进程停止 accept，已有 TCP 连接最多保持 `drain_timeout`（默认 10 分钟，可配置）后退出；UDP 会话直接交给新进程（旧进程停止读取即可）。
   - 不支持 fd 传递的部分要有降级方案：Snell 子进程由新进程重新拉起；nft 规则保留，由新进程接管；Xray 和 Hysteria2 入站如果无法接管 fd，就允许重新 bind，但必须先等旧进程关闭监听，并在报告里列出哪些协议做到了无缝。
4. **systemd 配合**：
   - 服务改为 `Type=notify`、`NotifyAccess=all`；
   - 新进程就绪后用 `sd_notify` 发送 `MAINPID=<新pid>` 和 `READY=1`（自己实现 sd_notify，就几行，往 `NOTIFY_SOCKET` 写数据报）；
   - 旧进程退出时不能让 systemd 认为服务停止了。
   - unit 文件模板放在 `deploy/agent/zproxy-agent.service`，M8 的安装脚本会使用它。
5. **回滚**：
   - 新进程在 60 秒内没有就绪（没连上主控，或者配置应用失败）：旧进程恢复 accept，杀掉新进程，上报 `UpgradeResult{OK:false}`，原二进制不动；
   - 新进程就绪后：用 rename 原子替换可执行文件，旧版本保留为 `zproxy-agent.prev`；
   - 新进程启动后 5 分钟内崩溃，由 systemd 重启，`ExecStartPre` 发现「上次升级未确认」时自动换回 `.prev`。具体机制自行设计，在报告里说明。
6. 上报 `UpgradeResult`，主控记录升级状态。

## 3. 主控
- 表 `agent_upgrades(node_id, target_version, state, message, started_at, finished_at)`，state 为 `pending` / `downloading` / `switching` / `succeeded` / `failed` / `rolled_back`。
- 接口：
  - `GET /api/agent-releases`：当前可用版本，读主控本地 `/dl/agent/`；
  - `POST /api/nodes/{id}/upgrade` `{version}`，以及批量 `POST /api/nodes/upgrade` `{node_ids, version}`。批量时串行，每次最多 2 个并发，前一个失败就停止后续；
  - `GET /api/nodes/{id}/upgrade`：查询进度。
- 节点列表和详情加 `agent_version`（已有）、`upgrade_available`（主控提供的版本比节点新）、`upgrade_state`。
- 升级相关操作全部写审计。

## 4. 测试
- 单元测试（`-race`）：
  - 签名：正确、篡改清单、篡改二进制、错误的公钥、多个公钥轮换；
  - 下载校验；
  - 回滚判定；
  - fd 传递的编解码；
  - sd_notify 的报文格式。
- `scripts/dev/e2e-f2.sh`（测试环境有锁）：
  - Agent 容器里需要 systemd 或等价的 PID 1 监管。可以用 dev 专用的、带 systemd 的 debian 镜像，容器名 `zproxy-f2-*`，只在 dev 使用。
  - 用例：
    1. 构建两个版本号不同的 Agent，用测试密钥签名；
    2. 节点运行旧版本，期间有持续的 TCP 下载（经 VLESS 入站和一条转发规则各一条），并且每秒发起新连接；
    3. 触发升级，新连接**零失败**，已有下载不中断（drain 时间内完成），版本更新，升级状态为 `succeeded`；
    4. 篡改签名后升级失败，旧版本继续运行；
    5. 构造一个启动后立即退出的新版本，验证自动回滚。
- 在报告里列出：每种协议和转发在切换过程中「新连接成功率」和「已有连接是否保留」的实测表。

## 5. 交付
按 AGENTS.md §4 格式交付。另外附上：
- 签名工具的用法；
- 公钥注入方式；
- 需要修改 wire 的建议（如有）；
- systemd unit 模板；
- 给前端的字段说明（交给 T2）。
