# 任务单 H0：Hysteria2 入站可行性验证（spike）

## 背景
用户要求支持 Hysteria2。决定用 `github.com/apernet/hysteria`（MIT）的 **core/server 库** 承载协议（QUIC + Hysteria2 认证 + Brutal 拥塞控制 + Salamander 混淆），不自研协议。和 Xray 接入一样，**解出的每条 TCP 流和 UDP 会话都必须交回我们的 `core.Handler`**（router），由我们做流量统计、tracker、出站策略；不使用 hysteria 自带的 outbound / ACL / 流量统计。

本任务只做可行性验证 + 最小适配层：**不改契约、不改主控、不改 web/**，不在 `proto/all` 注册。

## 1. 要回答的问题（报告里逐条给结论和证据）
1. **版本与依赖**：哪个版本的 hysteria core 能在 Go 1.26 下编译；它依赖的 `quic-go`（apernet 的 fork）与 Go 1.26 是否兼容；新增的直接和间接依赖与许可证；Agent 二进制体积变化。
2. **出站钩子**：server 配置里的 `Outbound` 接口（`TCP(reqAddr)` / `UDP(reqAddr)`）如何实现为「交给我们的 router」。TCP 需要返回一个 `net.Conn`，而我们的 router 是「拿到入站连接后自己拨号并转发」的模型 —— 说明你怎么把两种模型接起来（例如 `net.Pipe` 或自定义双向管道），数据拷贝次数和背压如何保证。
3. **用户认证与识别**：`Authenticator` 接口按密码查用户（`atomic.Pointer` 热更新、常量时间比较），返回的 id 怎样在 Outbound 回调里拿到（hysteria 会把 auth id 传给 Outbound 吗？如果不会，用什么办法关联 —— 例如 `EventLogger`/`TrafficLogger` 的回调、或包装 Outbound 的上下文），给出可靠的方案。
4. **流量统计**：不要依赖 hysteria 的 `TrafficLogger`；以我们 router 的计数为准。说明 UDP 的计数是否会因为 QUIC 分片而偏差。
5. **断开用户**：tracker 断开某用户的连接、或移除用户后，该用户已建立的 QUIC 连接如何被关闭（hysteria 的 `TrafficLogger` 返回 false 会断开客户端，可以利用；或其他方式）。
6. **证书**：TLS 证书来自配置（cert_pem/key_pem，与 AnyTLS 相同的形态），支持热替换时是否需要重启 listener。
7. **混淆与带宽**：Salamander 混淆（`obfs.salamander.password`）、服务端带宽上下限（`bandwidth.up/down`）、`ignoreClientBandwidth` 的含义，哪些需要暴露给用户配置。
8. **端口跳跃**：Hysteria2 客户端的端口跳跃（port hopping）在服务端需要 iptables/nftables 把端口范围转发到监听端口 —— 只评估，不实现，给出建议做法。

## 2. 交付代码
- `internal/core/hysteria2/`：实现 `core.Inbound`（Start、Close、UpdateUsers），内部持有 hysteria server；Outbound 钩子 → `core.Handler.HandleTCP` / `HandlePacket`；用户识别填进 `core.Metadata.UserID`。

## 3. 测试（只跑单元测试；**不要运行 scripts/dev/e2e-*.sh、up.sh、down.sh**，其他会话在用测试环境）
- 在测试里用 hysteria 的 **client 库** 连我们的 inbound（自签证书）：
  - 两个用户 TCP 往返 1 MiB、UDP 往返，计数归属正确；
  - 错误密码被拒；`UpdateUsers` 移除用户后新连接被拒、已有连接被断开；
  - Salamander 混淆开和关各一次；
  - tracker 断开后两端结束，goroutine 数回落（写明判定方法）；
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/core/hysteria2/...` 通过。
- `scripts/dev/go.sh vet ./...`、`scripts/dev/go.sh test ./...` 仍然通过；`scripts/dev/build.sh` 交叉编译 Agent 成功。
- 注意：T1 会话同时在做 Xray 嵌入的 spike（`internal/core/xray/`），也会改 go.mod / go.sum。**你们都只追加依赖，不要删除或降级对方的依赖**；`go mod tidy` 前先同步最新的本地 go.mod。如果出现依赖版本冲突（例如两边需要不同版本的同一个间接依赖），停下来在报告里说明，不要自行强行解决。

## 4. 交付
按 AGENTS.md §4 格式交付，附 §1 八个问题的结论，以及你对 wire 契约中 Hysteria2 入站设置的字段草案（证书、混淆、带宽、端口跳跃范围等）。
