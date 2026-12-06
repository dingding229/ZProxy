# 任务单 X1：Xray 承载的协议正式接入（VLESS / Trojan / VMess / 旧版 SS）

前置：X0 已验收（`internal/core/xray/` 适配层）。契约已定稿：`internal/wire/wire.go` 和 `docs/design/protocol-contract.md`（**先完整读这两个**）。**不得修改 wire.go。**
本任务**不做** XHTTP、VLESS Encryption、#12 上下行分离（留给 X2），**不改 web/**（T2 负责）。

## 1. Agent
- 把 `internal/core/xray` 从 spike 变成正式实现，按 `wire` 的结构体构造 Xray inbound：
  - `vless`：transport `tcp|ws|grpc`，security `none|tls|reality`，`flow` 为 `""|xtls-rprx-vision`，`decryption` 只接受 `none`（X2 再放开）；
  - `trojan`：transport `tcp|grpc`，security `tls|reality`；
  - `vmess`：transport `tcp|ws`，security `none|tls`；
  - `shadowsocks`：`aes-128-gcm|aes-256-gcm|chacha20-ietf-poly1305`，多用户，UDP 可选。
- 每个协议在 `core.Register` 注册，并在 `proto/all/all.go` 加导入。`UDP=false` 时拒绝 UDP（XUDP / UDP over Trojan 等都要拒）。
- TLS 证书用内存 PEM（`OneTimeLoading: true`，X0 的结论）；REALITY shortId 补零逻辑保留。
- 日志桥接沿用 X0，不打印凭据。
- **退役自研 VLESS**：删除 `internal/core/proto/vless`（含 XUDP 实现和测试），`proto/all` 去掉它；`vless_reality` 不再注册。

## 2. 主控
- 入站 API 放开 `vless`、`trojan`、`vmess`、`shadowsocks`，按 `protocol-contract.md` §3 严格校验组合。校验写在 `internal/master/server/inbound_validate_xray.go`，`inbounds.go` 只加注册行。
- 复用已有的 `reality-keypair`；新增通用自签证书接口 `POST /api/inbounds/tls-selfsigned`（与 `anytls-selfsigned` 共用同一个 handler，旧路径保留），前端所有 TLS 类协议改用新路径。
- 私钥返回规则沿用：`security.key_pem` 任何响应都不返回、编辑不提交则保留并返回 `cert_info`；`reality.private_key` 只在详情返回，列表不返回；审计中显示 `***`；所有响应附带由 reality 私钥推导的 `public_key`。
- `configbuild.mapUserCred` 按 `protocol-contract.md` §2 的凭据表加 case。
- **迁移 `migrations/sqlite/00003_vless_unify.sql`**：把 `protocol='vless_reality'` 的行改写为 `protocol='vless'`，settings 从 `VLESSRealitySettings` 转成 `VLESSSettings{flow, decryption:"none", udp, transport:{type:"tcp"}, security:{type:"reality", reality:{dest, server_names, private_key, short_ids}}}`。SQL 难以改写 JSON 时，用 goose 的 Go 迁移（在 `migrations/` 下按现有方式注册），并写单元测试覆盖转换。Down 迁移做反向转换（只对能表达为旧格式的行）。
- 主控收到 `protocol=vless_reality` 的创建 / 更新请求时返回 400 `protocol_deprecated`。

## 3. 测试
- 单元测试（-race 通过；Vision 用例按 X0 的 build tag 在 race 下跳过）：每种协议组合至少一个往返用例（可以表驱动），校验函数的合法 / 非法组合表驱动测试，迁移转换测试。
- `scripts/dev/e2e-x1.sh`（测试环境有锁，会自动排队；容器名 `zproxy-x1-*`）：
  - 客户端：**Xray**（`ghcr.io/xtls/xray-core`）、**sing-box**、**mihomo**，版本写死；
  - 组合（每个客户端跑它支持的组合，按 `docs/design/client-matrix.md` 判断，不支持的跳过并在输出里写明）：VLESS tcp+reality、tcp+reality+vision、tcp+tls、tcp+tls+vision、ws+tls、grpc+reality；Trojan tcp+tls、tcp+reality、grpc+reality；VMess tcp、tcp+tls、ws、ws+tls；Shadowsocks aes-256-gcm、chacha20-ietf-poly1305；
  - 每个组合：两个用户 TCP 5,000,000 字节、流量比值 1.0–1.05；开了 UDP 的组合做 DNS 查询并在统计里看到；
  - 回落：REALITY 入站用 curl --resolve 验证拿到 dest 证书、错 shortId 被拒、回落流量为 0；
  - 重置凭据 / 停用用户：抽 VLESS、Trojan、VMess、SS 各一个组合验证；
  - **迁移**：先用旧版本创建 `vless_reality` 入站（可以直接写 SQLite 行），升级后自动迁移为 `vless`，客户端用原配置仍能连通。
  - e2e-m1 到 e2e-m5 全部仍然通过；**e2e-m4 / e2e-m4b 里依赖 `vless_reality` 的部分改为 `vless`**（只改必要的地方，并在报告里列出）。
- 前端此时仍会发 `vless_reality`：报告里写明前端需要改什么（T2 会接手）。

## 4. 交付
按 AGENTS.md §4 格式交付，附：各客户端版本与配置片段（凭据 `***`）、组合 × 客户端的实测结果表、Agent 二进制体积、删除的文件列表。
