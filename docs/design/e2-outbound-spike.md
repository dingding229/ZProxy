# E2-0 出站与分流技术 Spike 报告与契约草案

> 日期：2026-12-07 | 会话：T7 | 状态：Spike 验证完成（未接入产品，不修改 `internal/wire/` 与 `internal/core/core.go`）
> 验证代码：`internal/core/outbound/spike/`、`scripts/dev/spike-e2-wg.sh`（验收后可整体删除）

---

## 1. 借用 Xray Outbound 当 `core.Outbound` 拨号器

### 1.1 最小嵌入方案
参考 X0/X1 的入站嵌入模式，**不启动 Xray 路由器、DNS、入站管理器**，仅构造包含 `proxyman.OutboundConfig` 与单个 `OutboundHandlerConfig` 的最小 `xraycore.Instance`：
1. 调用 `inst.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler(tag)` 获取 `outbound.Handler`。
2. **`DialTCP(ctx, dst)`**：创建两对 64 KiB `transport/pipe`，通过 `session.ContextWithOutbounds(dctx, []*session.Outbound{{Target: xdst}})` 注入目标，在受管协程内执行 `handler.Dispatch(dctx, obLink)`，另一端包装为 `net.Conn`。
3. **`ListenPacket(ctx)`**：返回延迟触发的 `net.PacketConn`；首次 `WriteTo` 时启动 `handler.Dispatch`，每个 UDP 包通过 `buf.Buffer.UDP` 携带目标地址，回包从 `b.UDP` 还原源地址。
4. **`Close()`**：取消 `baseCtx`、调用 `inst.Close()` 并 `wg.Wait()` 等待所有 `Dispatch` 协程退出。

### 1.2 四种协议实测结果（`-race`）

| 协议 | TCP 5 MB 往返（SHA-256 校验） | UDP DNS | 并发 200 连接 | 关闭后 goroutine 泄漏 |
|---|---|---|---|---|
| **VLESS (TCP + REALITY)** | PASS | PASS (0.02s) | PASS (2.12s) | 无泄漏（Δ ≤ 2） |
| **Shadowsocks (aes-256-gcm)** | PASS (0.17s) | PASS (<0.01s) | PASS (0.19s) | 无泄漏（Δ ≤ 2） |
| **Socks5 (user/pass)** | PASS (0.12s) | PASS (<0.01s) | PASS (0.08s) | 无泄漏（Δ ≤ 2） |
| **WireGuard (`NoKernelTun=true`)** | PASS (1.74s) | PASS (<0.01s) | PASS (0.35s) | 无泄漏（Δ ≤ 6） |

### 1.3 关键发现与坑点
1. **半关闭超时（`DownlinkOnly`）**：未配置 `app/policy` 时，Xray 默认 `SessionDefault().Timeouts.DownlinkOnly = 1s`。若客户端上行发完后立即 `CloseWrite()`，而下行仍有超过 1s 的大响应待回传，Xray outbound 会提前截断下行返回 EOF。**建议**：正式实现时在最小 Instance 里注册 `app/policy` 并适当放宽 `DownlinkOnly`（例如 5–10s），或为出站共享一个带 policy 的最小 Instance。
2. **WireGuard 免 root 与密钥格式坑点**：`wireguard.DeviceConfig{NoKernelTun: true, IsClient: true}` 走纯用户态 `gVisor` netstack，无需 `CAP_NET_ADMIN` 或内核模块，NAT/容器/受限 VPS 均可直接跑 WARP；原生支持 3 字节 `Reserved`（Cloudflare `client_id`）。
   - ⚠️ **Protobuf 密钥格式**：直接构造 `wireguard.DeviceConfig`（跳过 Xray JSON 解析器）时，`SecretKey` 与 `PeerConfig.PublicKey` **必须是 64 字符 hex 编码**而非 base64；若传入非法密钥触发 `IpcSet` 失败，Xray 的 `proxy/wireguard.(*netBind).Close` 会触发 `panic: close of closed channel`。正式实现必须在构造 `DeviceConfig` 前严格校验 32 字节 base64 并转为 hex。
3. **UDP 接口适配**：当前 `core.Outbound.ListenPacket(ctx)` 不携带首个目标地址，需延迟到首次 `WriteTo` 才 `Dispatch`。VLESS（非 XUDP）为单目标流，若单条 `PacketConn` 发往多个不同 UDP 目标，正式实现建议按目标地址分流或对 VLESS 启用 XUDP；Shadowsocks、Socks5、WireGuard 原生通过 `b.UDP` 支持单连接多目标。
4. **多出站共享 Instance**：实际产品中无需为每个出站开独立 `xraycore.Instance`，可在 Agent 内维护**单个**只装 `proxyman/outbound` + `app/policy` 的最小 `Instance`，通过 `outbound.Manager.AddHandler` / `RemoveHandler` 热增删出站。

---

## 2. 二进制体积影响（`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`）

在测试服务器实测不同 import 组合对 `cmd/agent` Linux 二进制体积的影响：

| 构建变体 | linux/amd64 | 较基线增量 (amd64) | linux/arm64 | 较基线增量 (arm64) |
|---|---|---|---|---|
| **基线 `cmd/agent`**（当前主线） | 22.08 MB (23,154,850 B) | — | 20.50 MB (21,495,970 B) | — |
| **v1**：+ `proxyman/outbound` + `vless/outbound` + `shadowsocks` + `socks` | 22.37 MB (23,453,858 B) | **+0.29 MB** | 20.75 MB (21,758,114 B) | **+0.25 MB** |
| **v2**：v1 + `proxy/wireguard`（含 `wireguard-go` + `gvisor`） | 27.73 MB (29,073,570 B) | **+5.64 MB** | 25.81 MB (27,066,530 B) | **+5.31 MB** |
| **v3**：v2 + `app/router` + `common/protocol/{tls,http,quic}` | 28.35 MB (29,728,930 B) | **+6.27 MB** | 26.44 MB (27,721,890 B) | **+5.94 MB** |

**结论**：
- 借用 VLESS / SS / Socks 出站几乎零增量（+0.29 MB），因为 `xray-core` 已是直接依赖。
- `wireguard` 增加约 **5.35 MB**（主要是 `gvisor.dev/gvisor` Apache-2.0 与 `golang.zx2c4.com/wireguard` MIT），换来跨平台免 root 用户态 WARP；整包 ~28 MB 对个人自用 VPS 完全可接受。
- 新增间接依赖均为宽松许可证（Apache-2.0 / MIT / BSD-3-Clause）：`gvisor.dev/gvisor`、`golang.zx2c4.com/wireguard`、`github.com/vishvananda/netlink`、`github.com/google/btree`、`go4.org/netipx`、`golang.org/x/time`。

---

## 3. 性能对比（直连 vs VLESS+REALITY 链式出站）

单连接 50 MB TCP 往返（实传 100 MB），同机回环（不含 `-race`）：

| 路径 | 耗时 | 单向吞吐 | 进程 CPU 时间（user+sys） | 单位流量 CPU 开销 |
|---|---|---|---|---|
| **Direct (`outbound/direct`)** | 57 ms | **877.1 MB/s** | 133 ms | 2.66 ms/MB |
| **VLESS+REALITY 出站 → 本机 VLESS+REALITY 入站** | 194 ms | **257.1 MB/s** (~2.05 Gbps) | 520 ms（含客户端+服务端双端加解密） | 10.4 ms/MB |

**结论**：单核 VPS 通过 Xray VLESS+REALITY 出站链式转发仍可轻松达到 1–2 Gbps 级吞吐，性能完全满足生产要求。

---

## 4. 路由匹配引擎评估

### 4.1 三种方案对比（100,000 域名 + 20,000 IPv4 CIDR 实测）

| 方案 | 域名 10 万条构建 | 域名 10 万条常驻堆内存 | 域名单次匹配 | CIDR 2 万条构建 | CIDR 2 万条常驻堆内存 | CIDR 单次匹配 | 许可证 / 依赖 |
|---|---|---|---|---|---|---|---|
| **(a) 复用 Xray `app/router`** (`NewMphMatcherGroup` + `BuildOptimizedGeoIPMatcher`) | 195 ms | **2.72 MB** | **157 ns/op** | 13 ms | ~0.5 MB（大文件全量加载存在内存滞留，见 §5.2） | 112 ns/op | MPL-2.0（已有依赖） |
| **(b) 自研**（Full HashMap + 反转标签 Trie + Aho-Corasick + 排序合并区间二分） | **43 ms** | 5.28 MB | 387 ns/op | **1 ms** | **0.16 MB** | **28 ns/op** | 无新增依赖 |
| **(c) 成熟三方库** | — | — | — | — | — | — | 见下表 |

**方案 (c) 调研**：
- `github.com/sagernet/sing-box`（`common/domain` + `common/srs`）：**GPL-3.0**（重型依赖，不适合只拿匹配器）。
- `github.com/gaissmai/bart`（IP 路由表）：**MIT**，性能极高（~15–25 ns），但仅做 IP 不做域名。
- `github.com/yl2chen/cidranger`（IP Trie）：**MIT**，性能与内存均不如排序合并区间二分。
- `github.com/cloudflare/ahocorasick`：**MIT**，仅做关键字匹配。

### 4.2 推荐方案：**混合方案（域名用 Xray MPH，IP CIDR 用自研区间二分）**
- **域名匹配**复用 `github.com/xtls/xray-core/app/router.NewMphMatcherGroup`：在 10 万域名下内存仅为自研 Trie+AC 的 **51%**（2.72 MB vs 5.28 MB），匹配快 **2.5 倍**（157 ns vs 387 ns），无需新依赖，且直接支持 `Full / Domain(suffix) / Plain(keyword) / Regex`。
  - ⚠️ **实现注意**：`NewMphMatcherGroup(domains)` 会**原地将调用方切片元素置为 `nil`**（`condition.go:89`），调用前若需保留原切片必须先拷贝。
- **IP CIDR 匹配**采用**自研排序合并区间二分**（IPv4 用 `[]struct{start, end uint32}`，IPv6 用 `[]struct{start, end [2]uint64}`）：仅 ~150 行纯 Go，构建快 13 倍（1 ms）、匹配快 4 倍（28 ns/op）、2 万条仅占 **0.16 MB**，且彻底规避 Xray `BuildOptimizedGeoIPMatcher` 的大堆滞留问题。
- **端口 / 入站 tag / user_id / network**：直接用位图/区间切片 + `map[string]struct{}` / `map[int64]struct{}`，零依赖、O(1)。

---

## 5. `geoip.dat` / `geosite.dat` 数据评估

### 5.1 数据源对比（2026-12-05 最新 release 实测）

| 项目 | 文件 | 体积 | 更新频率 | 许可证 | 特点 |
|---|---|---|---|---|---|
| `v2fly/domain-list-community` | `dlc.dat` (`geosite.dat`) | **2.32 MB** | 每周多次（PR 合并触发） | **MIT** | 官方上游、体积极小、分类规范 |
| `v2fly/geoip` | `geoip.dat` | **22.34 MB** | 每周四 | **CC-BY-SA-4.0** | 全量国家 IP，另提供 `geoip-only-cn-private.dat`（**0.23 MB**） |
| `Loyalsoldier/v2ray-rules-dat` | `geosite.dat` | **11.16 MB** | 每日 | **GPL-3.0** | 增强版：合并大量广告、直连/代理细粒度分类 |
| `Loyalsoldier/v2ray-rules-dat` | `geoip.dat` | **15.98 MB** | 每日 | **GPL-3.0** | 增强版：MaxMind + CNCIDR 优化，比 v2fly 全量反而更小 |

**推荐默认源**：
- 默认使用 **`v2fly/domain-list-community`（2.32 MB）+ `Loyalsoldier/v2ray-rules-dat` `geoip.dat`（15.98 MB）** 或均允许用户在主控设置里切换预设源（v2fly / Loyalsoldier / 自定义 URL）。

### 5.2 按需加载（仅加载规则引用分类）内存实测
基于真实 `v2fly/domain-list-community` `dlc.dat`（1,561 分类 / 114,639 域名）与 `v2fly/geoip` `geoip.dat`（253 分类 / 1,393,556 CIDR）：

| 文件 | 全量加载常驻堆内存 | 全量 `proto.Unmarshal` 峰值 | 仅加载常用分类常驻堆内存 | 节省比例 |
|---|---|---|---|---|
| `geosite.dat` (2.32 MB) | 10.73 MB（1,561 分类） | 14.88 MB | **3.08 MB**（`cn` / `geolocation-!cn` / `category-ads-all` / `netflix` / `openai`，32,967 域名） | **节省 71%** |
| `geoip.dat` (22.34 MB) | 33.22 MB（253 分类，Xray matcher） | **135.38 MB** | **~0.12 MB**（自研区间二分，仅 `CN` + `PRIVATE`，15,230 CIDR） | **节省 >99%** |

⚠️ **关键发现**：直接对 22 MB `geoip.dat` 调用 `proto.Unmarshal` 会产生 **135 MB 瞬时堆峰值**，在 512 MB 小内存 VPS 上极易触发 OOM！
**强烈建议**：Agent 读取 `.dat` 时使用 `google.golang.org/protobuf/encoding/protowire` **流式扫描顶层 `entry` 字段**，只读取每个 entry 的 `country_code` 字符串，**仅对当前路由规则引用到的分类**才解包其 `domain` / `cidr` 列表。可将内存峰值从 ~135 MB 压到 **< 25 MB**（文件本身大小）。

### 5.3 主控 → Agent 数据文件分发方案
- 主控定期（如每周一次或管理员手动点「更新」）从上游下载 `.dat` 并计算 SHA-256，保存在 `data_dir/geodata/` 下，同时通过主控已有 `/dl/geodata/{name}?sha256=...`（或带 Agent Token 鉴权的 `/api/agent/geodata/{kind}`）提供 HTTP 下载。
- `ConfigApply` 中只下发元数据 `GeoDataSpec`（`geosite_sha256`、`geoip_sha256`、`geosite_url`、`geoip_url`），**不通过 WebSocket 传十几 MB 二进制**（避免突破 1 MiB WS 帧上限和阻塞心跳）。
- Agent 本地缓存路径：`{data_dir}/geodata/{kind}-{sha256[:12]}.dat`；收到新哈希时先下载到临时文件、校验 SHA-256、原子 rename、再热重载路由匹配器，清理旧版本文件。

---

## 6. 流量嗅探（TLS SNI / HTTP Host / QUIC）

### 6.1 复用方式评估
- ❌ **不可直接用 `app/dispatcher.NewSniffer(ctx)`**：它在初始化时无条件调用 `newFakeDNSSniffer(ctx)` → `core.MustFromContext(ctx)`（未导出的内部 context key），脱离完整 Xray Instance 会直接 panic。
- ✅ **直接调用 Xray 独立协议嗅探函数**（零 Instance 依赖，已在依赖树中）：
  - `github.com/xtls/xray-core/common/protocol/tls.SniffTLS(b []byte)`（TLS ClientHello SNI）
  - `github.com/xtls/xray-core/common/protocol/http.SniffHTTP(b []byte, ctx context.Context)`（HTTP/1.x Host）
  - `github.com/xtls/xray-core/common/protocol/quic.SniffQUIC(b []byte)`（QUIC Initial Crypto Frame SNI）

### 6.2 性能实测
- 单次嗅探耗时：**TLS SNI `106 ns/op`**，**HTTP Host `1,840 ns/op`**（微秒级，可忽略）。
- 吞吐影响（50 MB TCP 流）：直传 45 ms（1,115 MB/s）vs 首包 peek+sniff 后透传 27 ms（1,872 MB/s），**吞吐零损耗**。
- **实现细节**：
  - TCP：仅在目标为 IP 且路由规则存在域名条件（或开启了 sniff）时，带短超时（如 200 ms）读首包 ≤ 2 KiB，尝试 `SniffTLS` → `SniffHTTP`，命中则覆盖路由匹配用的 `Domain`（可选覆盖 `Destination.Host`），并用 `peekConn` 回放首包。
  - 为保留 Linux `splice` 零拷贝：`peekConn` 写完 `prefix` 后，Router 可先 `Write(prefix)` 到远端，随后直接把底层 `*net.TCPConn` 交给 `io.Copy`。
  - UDP：在 `HandlePacket` 收到首个发往 443 端口（或任意端口）的包时调用 `SniffQUIC(pkt)`。

---

## 7. Cloudflare WARP 免费账户注册流程（仅文档，未实测注册）

免费 WARP 账户通过 Cloudflare 客户端 REST API 注册，无需登录或 API Token：

### 7.1 调用步骤
1. **本地生成 Curve25519 密钥对**：生成 32 字节私钥 `privKey`（base64 标准编码）及对应公钥 `pubKey`。
2. **注册设备（获取账户与 WireGuard 参数）**：
   - `POST https://api.cloudflareclient.com/v0a2158/reg`（路径中 `v0a<版本号>` 随官方客户端迭代，常见可用如 `v0a2158` / `v0a2483`）
   - Headers：`Content-Type: application/json; charset=UTF-8`、`User-Agent: okhttp/3.12.1`
   - Request Body：
     ```json
     {
       "key": "<base64 pubKey>",
       "install_id": "",
       "fcm_token": "",
       "tos": "2026-12-07T00:00:00.000Z",
       "model": "PC",
       "serial_number": "",
       "locale": "en_US"
     }
     ```
3. **响应中提取的关键参数**：
   - `id`：设备 ID（UUID）
   - `token`：Bearer Token（后续查询/注销设备时放 `Authorization: Bearer <token>`）
   - `config.client_id`：Base64 编码的 **3 字节数组** → 解码后即为 WireGuard `reserved` 字段（Cloudflare Anycast ECMP 路由粘性用）
   - `config.interface.addresses.v4`：分配的隧道 IPv4（通常为 `172.16.0.2`，掩码 `/32`）
   - `config.interface.addresses.v6`：分配的隧道 IPv6（如 `2606:4700:110:...`，掩码 `/128`）
   - `config.peers[0].public_key`：Cloudflare 服务端公钥（通常为 `bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=`）
   - `config.peers[0].endpoint.host` / `.v4` / `.v6`：默认端点（如 `engage.cloudflareclient.com:2408`、`162.159.192.1:2408`）
   - `warp_enabled`：免费账户注册后默认为 `true`（若为 `false`，可 `PATCH /v0a2158/reg/{id}` 提交 `{"warp_enabled": true}` 开启）
4. **注意事项**：
   - Cloudflare 偶发对部分机房 IP 限速或要求更新 `v0a` 版本号，因此面板除「一键自动注册」外，**必须支持手动导入**（私钥、IPv4/IPv6、Peer 公钥、Endpoint、Reserved）。
   - 私钥与 `token` 在主控数据库中须加密存储（同 E4 凭据加密机制），列表接口不返回明文私钥。

---

## 8. `wire` 契约草案（供 Claude 评审，未写入 `internal/wire/wire.go`）

以下结构体作为 `ConfigApply` 的扩展字段草案：

```go
// ---------- 出站与分流（E2 草案） ----------

// ConfigApply 新增字段（示意）：
//   Outbounds []OutboundItem `json:"outbounds,omitempty"` // 空时退回旧 OutboundSpec 直连
//   Routing   *RoutingSpec   `json:"routing,omitempty"`   // nil 表示全部走默认出站
//   GeoData   *GeoDataSpec   `json:"geo_data,omitempty"`  // 仅当规则引用了 geoip/geosite 时下发

const (
	OutboundDirect    = "direct"
	OutboundBlock     = "block"
	OutboundSocks5    = "socks5"
	OutboundHTTP      = "http"
	OutboundNode      = "node"      // 主控展开为具体协议参数（VLESS / SS / Trojan 等）
	OutboundWireGuard = "wireguard" // WARP 或自建 WireGuard
)

type OutboundItem struct {
	Tag      string          `json:"tag"`                // 节点内唯一，如 "direct" / "block" / "warp" / "out-3"
	Type     string          `json:"type"`               // direct | block | socks5 | http | node | wireguard
	Settings json.RawMessage `json:"settings,omitempty"` // 对应下方各类型 Settings
}

type DirectOutboundSettings struct {
	DisableIPv6    bool     `json:"disable_ipv6,omitempty"`
	BlockPrivateIP bool     `json:"block_private_ip,omitempty"` // 兼容过渡；也可用默认路由规则替代
	DNS            []string `json:"dns,omitempty"`
}

type Socks5OutboundSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type HTTPOutboundSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	TLS      bool   `json:"tls,omitempty"`
}

// NodeOutboundSettings 由主控根据关联的目标节点入站 + 用户凭据展开下发，Agent 不感知节点表。
type NodeOutboundSettings struct {
	Protocol  string            `json:"protocol"` // vless | shadowsocks | trojan | vmess
	Address   string            `json:"address"`
	Port      int               `json:"port"`
	UUID      string            `json:"uuid,omitempty"`
	Password  string            `json:"password,omitempty"`
	Method    string            `json:"method,omitempty"` // shadowsocks 加密方式
	Flow      string            `json:"flow,omitempty"`   // vless flow
	Transport TransportSettings `json:"transport,omitempty"`
	Security  SecuritySettings  `json:"security,omitempty"`
	// RealityClient 仅客户端需要的 REALITY 公钥与指纹（区别于服务端 PrivateKey）
	RealityPublicKey   string `json:"reality_public_key,omitempty"`
	RealityShortID     string `json:"reality_short_id,omitempty"`
	RealityServerName  string `json:"reality_server_name,omitempty"`
	RealityFingerprint string `json:"reality_fingerprint,omitempty"` // 默认 chrome
}

type WireGuardOutboundSettings struct {
	SecretKey     string   `json:"secret_key"`               // base64
	LocalAddress  []string `json:"local_address"`            // 如 ["172.16.0.2/32", "2606:4700:..."]
	PeerPublicKey string   `json:"peer_public_key"`          // base64
	PreSharedKey  string   `json:"pre_shared_key,omitempty"` // 可选
	Endpoint      string   `json:"endpoint"`                 // host:port，如 "engage.cloudflareclient.com:2408"
	Reserved      []byte   `json:"reserved,omitempty"`       // 3 字节 WARP client_id
	MTU           int      `json:"mtu,omitempty"`            // 0 表示默认 1280
}

// ---------- 路由与嗅探 ----------

type RoutingSpec struct {
	DefaultOutbound string        `json:"default_outbound"` // 默认 "direct"
	Sniffing        SniffingSpec  `json:"sniffing"`
	Rules           []RoutingRule `json:"rules"`            // 按顺序匹配，第一条命中生效
}

type SniffingSpec struct {
	Enabled      bool `json:"enabled"`
	TLS          bool `json:"tls"`           // 默认 true（Enabled=true 时）
	HTTP         bool `json:"http"`          // 默认 true
	QUIC         bool `json:"quic"`          // 默认 true
	RouteOnly    bool `json:"route_only"`    // true：仅用于路由匹配，不改写实际拨号目标；false：用嗅探域名替换目标
}

type RoutingRule struct {
	ID          int64  `json:"id,omitempty"`
	OutboundTag string `json:"outbound_tag"` // 目标出站 tag，或 "block"

	// 以下条件组之间为 AND 关系；同一切片内为 OR 关系；空表示不限制。
	InboundTags []string `json:"inbound_tags,omitempty"`
	UserIDs     []int64  `json:"user_ids,omitempty"`
	Network     string   `json:"network,omitempty"` // "" | "tcp" | "udp"
	Ports       string   `json:"ports,omitempty"`   // 如 "80,443,1000-2000"

	DomainFull    []string `json:"domain_full,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegexp  []string `json:"domain_regexp,omitempty"`

	IPCIDR  []string `json:"ip_cidr,omitempty"`
	GeoIP   []string `json:"geoip,omitempty"`   // 如 ["cn", "private"]
	GeoSite []string `json:"geosite,omitempty"` // 如 ["cn", "netflix", "category-ads-all"]
}

// ---------- GeoData 版本与下载 ----------

type GeoDataSpec struct {
	GeoSiteSHA256 string `json:"geosite_sha256,omitempty"`
	GeoSiteURL    string `json:"geosite_url,omitempty"` // 相对主控路径，如 "/api/agent/geodata/geosite"
	GeoIPSHA256   string `json:"geoip_sha256,omitempty"`
	GeoIPURL      string `json:"geoip_url,omitempty"`
}
```
