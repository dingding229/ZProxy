# 任务单 X0：Xray-core 嵌入可行性验证（spike）

## 背景

用户把协议范围扩大到了 VLESS 全系（TCP/WS/gRPC/XHTTP × TLS/REALITY/Vision/ENC、XHTTP 上下行分离）、Trojan、VMess、旧版 Shadowsocks、Hysteria2 等。决定采用**混合内核**：

- **Xray-core（MPL-2.0）作为 Go 库嵌入 Agent**，承载 VLESS 全系、Trojan、VMess、旧版 SS；
- Hysteria2 用 `apernet/hysteria` 的库（MIT），本 spike 不做；
- Socks5、SS2022、AnyTLS 保持自研。

关键要求：Xray 只负责**协议和传输层**，解出来的每条连接（TCP 和 UDP）都必须交回我们自己的 `core.Handler`（router），这样流量统计、tracker（在线、断开）、`BlockPrivateIP` 出站策略、访问日志都和自研协议一致。**不使用 Xray 自己的 outbound、routing、stats、DNS。**

本任务只验证可行性并产出一个最小可用的适配层，**不改契约文件、不改主控、不改 web/**，正式接入由后续任务单安排。

## 1. 要回答的问题（报告里逐条给结论和证据）

1. **版本**：哪个 Xray-core 版本能在 Go 1.26 下编译（go.mod 的 `go` 指令和 toolchain 要求）。如果最新版要求更高的 Go，选能用的最新版，列出缺失的功能（尤其 XHTTP、VLESS Encryption、Vision 是否都在）。和我们已有的 `github.com/xtls/reality` 版本是否冲突，如何处理。
2. **嵌入方式**：不启动完整的 Xray 实例配置文件，而是在代码里构造 inbound（`proxyman` 的 InboundHandler + 协议 + streamSettings）。说明你选的 API（`core.New` + 只放 inbound 和一个自定义 dispatcher，或者直接构造 `inbound.Handler`），以及为什么。
3. **连接交接**：Xray inbound 解出目标后会调用 `routing.Dispatcher.Dispatch(ctx, dest)` 或 `DispatchLink`。实现一个自定义 Dispatcher（feature 类型 `routing.Dispatcher`），把它转成我们的 `core.Handler.HandleTCP` / `HandlePacket`：
   - TCP：把 Xray 的 `transport.Link`（Reader/Writer 是 `buf.MultiBuffer`）包装成 `net.Conn`；
   - UDP：包装成 `core.PacketConn`，保证每个包的目标地址正确（VLESS/VMess 的 XUDP、Trojan 的 UDP、SS 的 UDP 都会走这里），并说明 Full Cone 行为。
4. **用户识别**：Xray 把认证出的用户放在 `session.Inbound.User`（`protocol.MemoryUser`，`Email` 字段）。约定 `Email = "<user_id>"`，在 dispatcher 里解析成我们的 user id，填进 `core.Metadata.UserID`。
5. **热更新用户**：用 `proxy.UserManager`（`AddUser` / `RemoveUser`）在不重启 inbound 的情况下增删用户；验证移除后新连接被拒、已有连接由 tracker 断开（我们自己的机制）。
6. **断开连接**：tracker 关闭我们包装的 `net.Conn` 时，Xray 侧的 Link 能被正确中断，goroutine 不泄漏。
7. **日志**：Xray 的日志接到我们的 slog（或至少静默），不打印用户 UUID / 密码。
8. **二进制体积和依赖**：引入后 Agent 二进制大小（之前 / 之后），新增的直接和间接依赖列表，许可证（Xray-core MPL-2.0；列出间接依赖里非 MIT/BSD/Apache/MPL 的）。

## 2. 交付代码

- `internal/core/xray/`：适配层
  - `dispatcher.go`：自定义 Dispatcher → `core.Handler`；
  - `conn.go`：Link ↔ `net.Conn` / `core.PacketConn`；
  - `inbound.go`：一个实现 `core.Inbound` 接口的类型，内部持有一个 Xray inbound，支持 `Start`、`Close`、`UpdateUsers`；
  - 本 spike 只需要支持两种组合：**VLESS + TCP + REALITY（含 Vision）** 和 **Trojan + TCP + TLS**。配置用 Go 结构体在测试里直接给出即可，不需要对接 `wire`。
- 不在 `proto/all` 注册，不影响现有协议。

## 3. 测试（只跑单元测试，**不要运行 scripts/dev/e2e-*.sh、up.sh、down.sh**，后端会话正在用测试环境）

- 在测试里同时启动一个 **Xray 客户端实例**（同一个库，做 outbound），通过它连到我们的 inbound：
  - VLESS + REALITY（flow 为空和 `xtls-rprx-vision` 各一次）、Trojan + TLS：TCP 往返 1 MiB，计数归属到正确的 user id；
  - UDP：VLESS（XUDP）和 Trojan UDP 往返；
  - `UpdateUsers` 移除用户后新连接失败；tracker 断开后两端都结束，`runtime.NumGoroutine()` 回落（允许小幅波动，写明判定方法）；
  - `-race` 通过：`CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/core/xray/...`
- `scripts/dev/go.sh vet ./...` 和全量 `scripts/dev/go.sh test ./...` 仍然通过（证明没有破坏现有包）。
- `scripts/dev/build.sh` 交叉编译 Agent 成功，报告体积。

## 4. 交付

按 AGENTS.md §4 格式交付，加上 §1 八个问题的结论。最后给出你对正式接入的建议：wire 契约应该怎样描述「协议 + 传输 + 安全层」的组合（字段草案），以及现有自研 VLESS（`internal/core/proto/vless`）是否应该退役改由 Xray 承载、迁移的风险。
