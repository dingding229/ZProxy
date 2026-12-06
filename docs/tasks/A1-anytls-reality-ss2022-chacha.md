# 任务单 A1：AnyTLS + REALITY；SS2022 chacha20 每用户端口

前置：M5（含内存返工）已验收。契约已定稿：`internal/wire/wire.go` 和 `docs/design/protocol-contract.md`（**先完整读**），客户端调研见 `docs/design/client-matrix.md`。**不得修改 wire.go，不改 web/。**
T1 在做 X1（Xray 协议，会删除 `internal/core/proto/vless`），T3 在做 H1（Hysteria2 + `internal/agent/nft`），注意文件约定（protocol-contract.md §2.1）。

## 1. AnyTLS + REALITY
- `wire.AnyTLSSettings` 新增 `security`（空 = tls）和 `reality`。`security=reality` 时 TLS 层换成 `xtls/reality` 服务端握手（与原自研 VLESS 用法相同；该包将被 X1 删除，**把需要的 REALITY 服务端封装提取到 `internal/core/realitysrv`（或类似）作为公共小包**，不要从 vless 包引用）。认证失败的回落由 REALITY 库完成；回落连接不计流量。
- 主控校验（写在 `inbound_validate_anytls.go`，把现有 anytls 校验迁过去，`inbounds.go` 只留注册行）：`security=reality` 时校验规则同 VLESS REALITY（dest、server_names、short_ids、private_key），不需要证书；响应规则沿用（reality 私钥只在详情返回，附带 public_key）。
- e2e：客户端只有 MeowX 支持（R1 结论），开源侧没有能自动化的客户端：用 Go 写一个最小 AnyTLS + REALITY 客户端（复用单元测试里的自研客户端 + uTLS REALITY 握手），在 `scripts/dev/e2e-a1.sh` 里以容器运行；验证 TCP 5MB 比值、UoT UDP DNS、回落（curl --resolve 拿到 dest 证书）、错 shortId 被拒。报告里给出 MeowX 的配置片段，真机由用户验证。

## 2. SS2022 chacha20-poly1305（每用户独占端口）
- R1 已确认 SIP023 不支持 chacha20 多用户。方案：`method=2022-blake3-chacha20-poly1305` 时，入站不使用 `port`，改用 `port_range_start/end`，每个用户在范围内分配一个独占端口，各自一个单用户 SS2022 服务（sing-shadowsocks 的单用户 Service），密钥是该用户的 32 字节 key（由 users.ss_key 派生，写清派生方式）。aes 方法行为不变（范围必须为 0）。
- **通用端口范围分配（Snell 会复用）**：
  - 迁移 `00004_user_ports.sql`：新建 `user_ports(inbound_id, user_id, port, PRIMARY KEY(inbound_id,user_id), UNIQUE(node 维度的 port 唯一性按你的设计保证))`，把 `snell_ports` 的数据迁过去并删除 `snell_ports`；`ListSnellPortsByNode` 等改为通用的 `ListUserPortsByNode`。
  - store 提供分配 / 回收：用户加入入站（全部用户变化、指定用户变化、新建 / 删除 / 停用用户）时分配或回收；分配稳定（已有用户端口不变）；范围耗尽返回 409 `port_range_exhausted`；范围与同节点其他入站端口、其他范围冲突时 400。
  - 入站详情和列表返回 `user_ports: [{user_id, user_name, port}]`（数组，按 port 升序；前端已按此格式实现）。
  - 端口范围类入站（ss2022 chacha20、之后的 snell）前端提交 `port: 0`：主控对这类入站跳过 port 的 1–65535 校验，并把 port 存为 0。
  - 单元测试覆盖分配稳定性、回收、冲突、耗尽、并发（-race）。
- Agent：ss2022 入站在 chacha20 模式下按 `UserCred.Port` 为每个用户起独立监听；用户变化时只增删变化的用户监听；流量按用户计入。
- e2e `scripts/dev/e2e-a1.sh`：sing-box 和 mihomo 各两个用户（各自端口、各自密钥），TCP 5MB 比值、UDP DNS、重置凭据（该用户端口不变、新密钥生效）、停用用户（端口不再监听）、范围耗尽返回 409。

## 3. 通用
- 测试环境有锁（自动排队）；手动重启容器用 `scripts/dev/envlock.sh`。
- e2e-m1 到 e2e-m5 全部仍然通过（以及当时已存在的 e2e-x1、e2e-h1）。
- 按 AGENTS.md §4 格式交付，附客户端配置片段（密钥 `***`）、迁移内容、端口分配接口说明（给 M6 用）。
