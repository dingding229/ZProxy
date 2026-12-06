# 任务单 M5：AnyTLS 入站

前置：M4b 已验收。本任务只动后端，**不要改 `web/`**（T1、T2 在接新接口）。

## 1. 范围

- `internal/core/proto/anytls`：**按 `anytls/anytls-go` 仓库的 `docs/protocol.md` 自研**。
  - 参考实现**没有许可证**：只能读协议文档自己实现，**不得复制或改写**它的源代码（包括结构、注释）。在报告里说明你参考了哪些文档章节。
  - TLS 层用标准库 `crypto/tls`，证书来自 `wire.AnyTLSSettings` 的 `cert_pem` / `key_pem`。
  - 认证：客户端首包 `sha256(password)` + padding 长度 + padding；按用户密码（`users.anytls_pass`）的 sha256 查表，`atomic.Pointer` 热更新，常量时间比较。认证失败的处理照协议文档（不要给探测者明显的特征，例如立即 RST；按文档建议处理，并在报告里说明）。
  - 会话层：帧格式、全部命令（含 settings、updatePaddingScheme、synack、心跳、serverSettings 等协议文档列出的命令），一个 TLS 连接上多个流；每个流首部的目标地址交给 router；流量归属到认证用户，进 tracker；tracker 断开用户时整个会话关闭。
  - padding 方案：`padding_scheme` 为空时用协议默认方案；非空时按文档格式校验并下发给客户端。
  - UDP：支持 sing-box / mihomo 使用的 UDP-over-TCP（v2，特殊目标地址 `sp.v2.udp-over-tcp.arpa`）。照 sing 的 UoT 文档实现，单元测试覆盖。
  - 协议名 `wire.ProtoAnyTLS`，在 `proto/all` 注册。
- 主控：入站 API 放开 `anytls`，校验：
  - `cert_pem` / `key_pem` 能用 `tls.X509KeyPair` 解析、证书未过期，响应和列表里**不返回 `key_pem`**（详情接口也不返回，只返回证书的 CN / SAN / 到期时间），审计日志中显示为 `***`；
  - 新增 `POST /api/inbounds/anytls-selfsigned`：参数 `server_name`，生成 ECDSA P-256 自签证书（有效期 10 年），返回 `cert_pem`、`key_pem` 供前端填入表单（只在这一次响应里出现私钥）；
  - `padding_scheme` 格式校验。
- 编辑入站时若未提交新的 `key_pem`，保留原值（前端不会回填私钥）。

## 2. 测试

### 2.1 单元测试（-race 通过）
- 帧编解码、各命令、截断和非法输入不 panic（`FuzzAnyTLSFrame`，至少 30 秒）；
- 两个用户、多流并发 TCP 往返，计数归属正确；错误密码被拒；`UpdateUsers` 移除用户后新连接被拒；
- UoT UDP 往返；padding 方案下发；
- 用 Go 写一个最小客户端做往返测试即可（同样只依据协议文档）。

### 2.2 e2e：`scripts/dev/e2e-m5.sh`
- 客户端：**sing-box**（AnyTLS 出站）和 **mihomo**（AnyTLS 出站），镜像版本写死（需要支持 anytls 的版本，在报告里写明），容器名以 `zproxy-` 开头，用完删除。
- 每个客户端：两个用户；TCP 下载 5,000,000 字节，流量比值 1.0–1.05；UDP DNS 查询成功并在统计中看到。
- 自签证书：用 `anytls-selfsigned` 生成，客户端配置 `insecure: true`（或指纹固定，二选一，说明理由）。
- 重置凭据：旧密码失败、新密码成功、另一个用户不受影响；停用用户后连接被拒。
- e2e-m1、e2e-m2、e2e-m3、e2e-m4、e2e-m4b 仍然全部通过。

## 3. 交付
按 AGENTS.md §4 格式交付，另附：客户端版本和配置片段（密码 `***`）、go.mod 变化（预期无新依赖）、对认证失败处理方式的说明、你参考的协议文档章节。

## 4. 已知小问题，顺手修掉
- `hub` 写 `users.last_active_at` 时直接用了 Agent 上报的 `rep.Time`，Agent 时钟偏快会写入未来时间：取 `min(rep.Time, 主控当前时间)`。
