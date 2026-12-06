# 任务单 M4：VLESS + Reality 入站

前置：M3 已验收。本任务只动后端，**不要改 `web/`**；T2 会话正在 `docs/design/proposals/` 下做 UI 原型，也不要碰。

## 1. 范围

- `internal/core/proto/vless`：**自研** VLESS 协议（参照 Xray 的 VLESS 协议文档实现）。
  - 请求头：version、UUID（16 字节）、addons、cmd、port、地址类型和地址；响应头：version 加长度为 0 的 addons。
  - cmd：`1` TCP 必做；`2` UDP 必做（单一目标，每个包 2 字节长度前缀）；`3` Mux/XUDP 本阶段**不做**，收到时关闭连接并打 debug 日志。
  - 用户按 UUID 认证，`atomic.Pointer` 保存用户表，热更新。比较 UUID 用常量时间比较。
- `internal/core/proto/reality`（或作为 vless 入站的 TLS 层）：使用已批准依赖 `github.com/xtls/reality` 做服务端握手。
  - 配置来自 `wire.VLESSRealitySettings`：`dest`、`server_names`、`private_key`、`short_ids`，`MaxTimeDiff` 取 1 分钟。
  - 认证失败（SNI 不匹配、shortId 错误、非 Reality 客户端）时，由库**透明转发到 dest**。浏览器直接访问端口，应当看到伪装网站的真实证书和页面。
  - 回落连接不计入任何用户的流量，也不进入 tracker。
- 协议名 `wire.ProtoVLESSReality`，在 `proto/all` 中注册。
- **flow**：本阶段只支持 `""`（不启用流控）。`xtls-rprx-vision` 由主控在创建或修改入站时拒绝，返回 400 `flow_not_supported`，提示「Vision 将在后续版本支持」。Vision 另立任务。

## 2. 主控

- 入站 API 放开 `vless_reality`，严格校验：
  - `dest` 必须是 `host:port`；
  - `server_names` 非空，且都是合法域名；
  - `short_ids` 每项是 0–16 位偶数长度的十六进制，允许空串，最多 8 个；
  - `private_key` 是 32 字节 x25519 私钥，raw url base64。
- 实现 `POST /api/inbounds/reality-keypair`，返回 `{private_key, public_key}`。
- 入站详情和列表的响应附带由私钥推导出的 `public_key`。私钥只在入站详情里返回，列表里不返回；审计日志中私钥显示为 `***`。
- UUID 取自 `users.uuid`；重置凭据后下发到相关节点（复用 `applyChange`）。

## 3. 测试

### 3.1 单元测试（-race 通过）

- VLESS 头解析：各地址类型、addons 非空时正确跳过、非法版本或非法 cmd 被拒、截断的输入不 panic（加一个 fuzz 测试 `FuzzParseRequest`，至少跑 30 秒）。
- 两个用户各自 TCP 和 UDP 往返正确、计数归属正确；错误 UUID 被拒；`UpdateUsers` 移除用户后新连接被拒。
- Reality：用库自带的客户端，或者直接用 uTLS 加 Reality 客户端逻辑测试握手成功；错误 shortId 时走回落（用一个本地 TLS 服务作 dest，验证拿到的是 dest 的证书）。

### 3.2 e2e：`scripts/dev/e2e-m4.sh`

- 客户端：**sing-box**、**mihomo**、**Xray**（`ghcr.io/xtls/xray-core`），三个都跑。镜像版本写死，容器名以 `zproxy-` 开头，在 `zproxy-dev` 网络内直连 agent，用完删除。
- 每个客户端覆盖：
  - 两个用户；TCP 下载 5,000,000 字节，流量比值 1.0–1.05；
  - UDP DNS 查询成功，并在统计中看到。客户端的 UDP 封装方式（packet_encoding / xudp）显式配置为本阶段支持的方式，并在报告里说明三个客户端的默认值分别是什么、默认配置下是否能用。
- 回落：`curl --resolve <server_name>:<port>:<agent IP> https://<server_name>:<port>/` 拿到的证书主体与 dest 一致（dest 用 `www.microsoft.com:443` 或另一个稳定站点）；错误 shortId 的客户端连接失败；流量统计中没有回落流量。
- 重置凭据：旧 UUID 失败、新 UUID 成功、另一个用户不受影响；停用用户后连接被拒。
- e2e-m1、e2e-m2、e2e-m3 仍然全部通过。

## 4. 交付

按 AGENTS.md §4 格式交付。另附：

- 三个客户端的版本和配置片段（UUID、私钥用 `***` 代替）；
- go.mod 变化；
- 许可证：xtls/reality 是 MPL-2.0。说明我们只以库的方式引用；如果复制或修改了它的任何源文件，要保留许可证头并列出这些文件；
- 你对 Vision 实现工作量的评估，以及需要做哪些事，供下个任务单参考。
