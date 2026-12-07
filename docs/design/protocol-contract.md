# 协议扩展：契约（定稿）

状态：**已定稿**（X0、H0 验收后）。契约代码已写入 `internal/wire/wire.go`，以代码为准；执行者不得修改 wire.go，有问题在报告里提出。

## 1. 协议承载

| # | 协议组合 | 承载 | 备注 |
|---|---|---|---|
| 1–4 | VLESS TCP + REALITY/TLS（± Vision） | Xray | 取代自研 `proto/vless` 后退役（待 X0 评估） |
| 5 | VLESS TCP + Encryption（ENC） | Xray | sing-box、Quantumult X、Loon 不支持 → 订阅过滤 |
| 6 | VLESS WS + TLS | Xray | |
| 7 | VLESS gRPC + REALITY | Xray | |
| 8–11 | VLESS XHTTP + REALITY / TLS / None / ENC | Xray | None 用于 CDN / nginx 后面 |
| 12 | VLESS XHTTP 上下行分离（上行 CDN、下行 REALITY） | Xray | 服务端形态待调研（见 §4） |
| 13–15 | Trojan TCP + TLS / REALITY，gRPC + REALITY | Xray | |
| 16–19 | VMess TCP / WS × None / TLS | Xray | |
| 20 | Shadowsocks AEAD（aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305） | Xray | 多用户 |
| 21 | SS2022 aes-128 / aes-256 | 自研（已有） | 多用户 EIH |
| 21 | SS2022 chacha20-poly1305 | 自研，**每用户一个端口** | 规范不支持多用户 EIH；端口分配复用 Snell 的端口范围机制 |
| 22 | Hysteria2 | apernet/hysteria 库 | |
| 23 | AnyTLS + TLS | 自研（已有） | |
| 24 | AnyTLS + REALITY | 自研 + xtls/reality | 只有 MeowX 支持 → 订阅过滤 |
| — | Socks5 | 自研（已有） | |
| — | Snell v4/v5/v6 | 托管 snell-server | M6 |

## 2. wire 结构

见 `internal/wire/wire.go`：`ProtoVLESS / ProtoTrojan / ProtoVMess / ProtoShadowsocks / ProtoHysteria2`，
共用的 `TransportSettings`、`SecuritySettings`、`RealitySettings`，以及 `VLESSSettings`、`TrojanSettings`、`VMessSettings`、
`ShadowsocksSettings`、`Hysteria2Settings`；`AnyTLSSettings` 新增 `security` + `reality`；`SS2022Settings` 和 `SnellSettings` 新增端口范围。
`ProtoVLESSReality` / `VLESSRealitySettings` 已标记 Deprecated，由迁移 00003 改写。

凭据映射（`configbuild.mapUserCred`）：
| 协议 | UserCred 字段 | 来源 |
|---|---|---|
| vless、vmess | UUID | users.uuid |
| trojan、hysteria2 | Password | users.uuid 的字符串 |
| shadowsocks（旧版） | Password | users.ss_key 的字符串 |
| ss2022 aes | Key | DeriveSS2022UserKey(users.ss_key) |
| ss2022 chacha20 | Key + Port | 32 字节派生密钥 + 分配的独占端口 |
| anytls | Password | users.anytls_pass |
| snell | PSK + Port | users.snell_psk + 分配的独占端口 |

## 3. 组合合法性（主控校验）
- Vision 只允许 VLESS + `tcp` + `tls|reality`；ENC（decryption ≠ none）只允许 VLESS + `tcp|xhttp` + `security=none`；REALITY 只允许 `tcp|grpc|xhttp`；`ws` 只允许 `none|tls`。
- Trojan：security 必须是 `tls|reality`，transport `tcp|grpc`（grpc 只配 reality 按用户清单，tls 也允许）。VMess：transport `tcp|ws`，security `none|tls`。
- 证书私钥（tls.key_pem、hysteria2.key_pem、anytls.key_pem）和 reality.private_key 的返回规则沿用现有约定：key_pem 任何响应都不返回、编辑时不提交则保留；reality 私钥只在详情返回。
- **VLESS Encryption（ENC）与 XHTTP 订阅参数（供 M7 订阅生成使用）**：
  - 服务端 `settings.decryption` 存入 `inbounds.settings_json` 并下发给 Agent；客户端 `encryption` 串由 `server.DeriveVLESSEncryption(settings.decryption)` 确定性推导（支持 X25519 32B 与 ML-KEM-768 64B 密钥），无需单独存储列。
  - 列表接口不返回 `settings.decryption` 与 `vless_encryption`；详情接口返回 `settings.decryption` 与派生字段 `vless_encryption`。
  - 订阅输出：VLESS URI 查询参数填 `encryption=<vless_encryption>`；mihomo 填 `encryption: <vless_encryption>`；sing-box / Quantumult X / Loon 不支持 ENC，订阅自动过滤。
  - XHTTP 订阅参数：`type=xhttp`、`path`、`host`、`mode`（`auto|packet-up|stream-up|stream-one`）、`extra`（若有）。

## 2.1 分工与文件约定（并行开发防冲突）
| 任务 | 会话 | 内容 | 迁移编号 |
|---|---|---|---|
| X1 | T1 | Xray 承载：VLESS（tcp/ws/grpc × none/tls/reality ± Vision）、Trojan、VMess、旧版 SS；退役自研 vless | 00003 |
| X2 | T1 | XHTTP 全部模式、VLESS Encryption、#12 上下行分离 | — |
| H1 | T3 | Hysteria2 正式接入 + `internal/agent/nft`（table inet zproxy 管理器，端口跳跃） | — |
| A1 | 后端 | AnyTLS + REALITY；SS2022 chacha20 每用户端口（通用端口范围分配，Snell 复用） | 00004 |
| M6 | 后端 | Snell v4/v5/v6（复用 A1 端口分配和 H1 的 nft 管理器） | 00005 |
| UI | T2 | 入站表单按能力矩阵逐个接入 | — |
| F1 | T4 | 端口转发（合并 Forward-Go，见 `forward-merge.md`）：`internal/agent/forward`、`forwards` 表、`store.NodePortUsage` 统一端口占用查询；goose 开启 AllowOutofOrder | 00006 |

- 主控校验：每个协议的校验写在独立文件 `internal/master/server/inbound_validate_<proto>.go`，`inbounds.go` 里只加一行注册；不要大改 `inbounds.go` 的公共流程。
- configbuild：只在 `mapUserCred` 的 switch 里加自己的 case。
- Agent 注册：在 `proto/all/all.go` 加一行导入。
- 测试环境有锁（`scripts/dev/env.sh` 的 `acquire_env_lock`），e2e、up、down 自动排队；手动重启容器必须用 `scripts/dev/envlock.sh` 包装。

- 端口：同节点所有入站（含 Snell / SS2022 chacha20 的端口范围、Hysteria2 的 UDP 端口和端口跳跃范围）不得冲突；Hysteria2 占用 UDP，可以和同端口的 TCP 入站共存。端口转发规则也在同一个端口空间里（按 tcp/udp 分别判断）；F1 提供 `store.NodePortUsage`，之后各协议校验改为调用它。

## 4. 待调研
- #12 XHTTP 上下行分离在服务端的形态：是否同一个 XHTTP 入站同时接收「CDN → nginx → 明文 / TLS」和「REALITY 直连」两路，还是两个入站共享会话；对我们的端口和反代约定有什么要求。
- 订阅（M7）需要一张「协议组合 × 客户端」支持矩阵，用于过滤（例如 #5、#11 不发给 sing-box / Quantumult X / Loon，#24 只发给 MeowX）。
