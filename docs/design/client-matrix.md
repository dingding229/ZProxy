# 客户端协议支持矩阵与订阅格式调研（R1）

> 调研日期：2026-12-06
> 用途：为 ZProxy M7（多格式订阅生成与自动过滤）及协议扩展定稿提供权威依据。
> 原则：所有结论均附官方文档、源码仓库或发布记录链接；无权威一手依据的项明确标注「未确认」，不猜测。

---

## 0. 调研对象与当前版本

| 客户端 | 内核 / 生态 | 调研时版本（2026-12） | 说明 | 来源 |
|---|---|---|---|---|
| **mihomo** | Clash Meta 内核（Clash Verge Rev / FlClash / Clash Mi 等 GUI 共用） | `v1.19.34+`（持续滚动发布） | 开源跨平台规则代理内核 | https://github.com/MetaCubeX/mihomo/releases |
| **sing-box** | SagerNet 官方内核（SFI / SFA / SFM） | `v1.14.x`（`v1.15` alpha 进行中） | 通用跨平台代理平台 | https://github.com/SagerNet/sing-box/releases |
| **Xray-core** | v2rayN（桌面）/ v2rayNG（Android）核心 | `v26.x`（Go 模块 `v1.260327.0`+） | VLESS / REALITY / XHTTP / ENC 源头实现 | https://github.com/XTLS/Xray-core/releases |
| **Shadowrocket** | 自研闭源（iOS / macOS） | `v2.2.93`（2026-10） | iOS 轻量代理客户端 | https://apps.apple.com/app/shadowrocket/id932747118 |
| **Surge** | 自研闭源（iOS / macOS / tvOS） | `Surge 6`（iOS 6.x / Mac 6.12+） | 专业网络调试与代理工具，Snell 作者 | https://manual.nssurge.com/ |
| **Quantumult X** | 自研闭源（iOS / macOS） | `v1.9.x`（1.5.0+ 起支持 VLESS） | 规则/重写向客户端 | https://github.com/crossutility/Quantumult-X |
| **Loon** | 自研闭源（iOS / tvOS） | `v3.5.2+` | iOS 规则与插件生态客户端 | https://nsloon.app/docs/Node |
| **Stash** | 类 Clash 闭源（iOS / macOS / tvOS） | `v3.x`（未确认具体小版本号） | 兼容 Clash YAML 的苹果生态客户端 | https://stash.wiki/proxy-protocols/proxy-types |
| **Hiddify** | 定制 `hiddify-sing-box` + Xray（跨平台） | 见 GitHub Releases（未确认具体小版本号） | 面向强审查网络的开源客户端，扩展了上游 sing-box | https://github.com/hiddify/hiddify-app/releases |
| **Egern** | 自研闭源（iOS / macOS） | `v2.x`（未确认具体小版本号） | YAML 配置的现代苹果生态客户端 | https://egernapp.com/ |
| **MeowX** | **`meowx-core`**（`mmwx-group` 基于 mihomo 深度 fork） | 见 `mmwx-group` Releases（未确认具体版本号） | Apple 原生 Swift 客户端（`meowx.net`）+ Android/Windows `meowC`（Flutter）+ OpenWrt/Docker；内置 AnyTLS+REALITY、Snell v6 等补丁 | https://github.com/mmwx-group/meowx-core |

---

## 1. 协议组合 × 客户端支持矩阵

图例：
- `✅`：原生支持
- `⚠️`：部分支持或有明确版本/功能限制（见文末脚注）
- `❌`：不支持（订阅生成时应自动过滤）
- `未确认`：未找到官方文档/源码/Release 明确依据，M7 过滤表保守处理（默认不下发或留待实测）

> 行编号与 [protocol-contract-draft.md](file:///Volumes/SSD/项目/ZProxy/docs/design/protocol-contract-draft.md) §1 保持一致。

| # | 协议组合 | mihomo | sing-box | Xray-core (v2rayN/NG) | Shadowrocket | Surge 6 | Quantumult X | Loon | Stash | Hiddify | Egern | MeowX |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | VLESS TCP + TLS | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 2 | VLESS TCP + TLS + Vision | ✅ | ✅ | ✅ | ✅ | ✅[^s-udp] | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 3 | VLESS TCP + REALITY | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 4 | VLESS TCP + REALITY + Vision | ✅ | ✅ | ✅ | ✅ | ✅[^s-udp] | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 5 | VLESS TCP + Encryption (ENC) | ✅ | ❌[^sb-enc] | ✅ | ✅ | ✅ | ❌[^qx-enc] | ❌[^ln-enc] | 未确认 | ✅[^hd-core] | 未确认 | ✅[^mx-fork] |
| 6 | VLESS WS + TLS | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 7 | VLESS gRPC + REALITY | ✅ | ✅ | ✅ | ✅ | ✅[^s-grpc] | 未确认 | 未确认 | ✅ | ✅ | 未确认 | ✅ |
| 8 | VLESS XHTTP + REALITY | ✅ | ⚠️[^sb-xhttp] | ✅ | ✅ | ✅ | 未确认 | ✅ | ✅ | ✅[^hd-core] | ❌[^eg-xhttp] | ✅ |
| 9 | VLESS XHTTP + TLS | ✅ | ⚠️[^sb-xhttp] | ✅ | ✅ | ✅ | 未确认 | ✅ | ✅ | ✅[^hd-core] | ❌[^eg-xhttp] | ✅ |
| 10 | VLESS XHTTP + None（反代后） | ✅ | ⚠️[^sb-xhttp] | ✅ | ✅ | ✅ | 未确认 | ✅ | ✅ | ✅[^hd-core] | ❌[^eg-xhttp] | ✅ |
| 11 | VLESS XHTTP + ENC | ✅ | ❌[^sb-enc] | ✅ | ✅ | ✅ | ❌[^qx-enc] | ❌[^ln-enc] | 未确认 | ✅[^hd-core] | ❌[^eg-xhttp] | ✅[^mx-fork] |
| 12 | VLESS XHTTP 上下行分离（CDN + REALITY） | ⚠️[^mh-split] | ❌[^sb-xhttp] | ✅ | 未确认 | 未确认 | ❌ | ✅[^ln-split] | ✅[^st-split] | 未确认 | ❌ | ⚠️[^mx-fork] |
| 13 | Trojan TCP + TLS | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 14 | Trojan TCP + REALITY | ✅ | ✅ | ✅ | ✅ | 未确认 | 未确认 | 未确认 | ✅ | ✅ | 未确认 | ✅ |
| 15 | Trojan gRPC + REALITY | ✅ | ✅ | ✅ | ✅ | ❌[^s-grpc] | ❌ | 未确认 | ✅ | ✅ | 未确认 | ✅ |
| 16 | VMess TCP + None | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 17 | VMess TCP + TLS | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 18 | VMess WS + None | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 19 | VMess WS + TLS | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 20 | Shadowsocks AEAD（aes-128/256-gcm, chacha20-ietf-poly1305） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 21a | SS2022 aes-128-gcm / aes-256-gcm（EIH 多用户） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 21b | SS2022 chacha20-poly1305（单用户独立端口） | ✅ | ✅ | ✅ | ✅ | ⚠️[^s-ss22] | 未确认 | ✅ | ✅ | ✅ | 未确认 | ✅ |
| 22a | Hysteria2（基础 TLS/QUIC） | ✅ | ✅ | ✅[^xr-hy2] | ✅ | ✅ | ❌[^qx-hy2] | ⚠️[^ln-hy2] | ✅ | ✅ | ✅ | ✅ |
| 22b | Hysteria2 + Salamander 混淆 | ✅ | ✅ | ✅[^xr-hy2] | ✅ | ✅[^s-sal] | ❌ | 未确认 | ✅ | ✅ | 未确认 | ✅ |
| 22c | Hysteria2 端口跳跃（Port Hopping） | ✅ | ✅ | ✅[^xr-hy2] | ✅ | ✅[^s-hop] | ❌ | ⚠️[^ln-hy2] | ✅ | ✅ | 未确认 | ✅ |
| 23 | AnyTLS + TLS | ✅ | ✅[^sb-any] | ✅[^xr-any] | ✅ | ✅ | ✅ | 未确认 | ✅ | 未确认 | ✅ | ✅ |
| 24 | AnyTLS + REALITY | ❌[^mh-anyr] | ❌ | ⚠️[^xr-anyr] | ❌ | ❌ | ⚠️[^qx-anyr] | ❌ | ❌ | ❌ | ❌ | ✅[^mx-anyr] |
| — | Socks5（TCP + UDP） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| — | Snell v4 | ✅ | ⚠️[^sb-snell] | ❌ | ✅ | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ | ✅ |
| — | Snell v5 | ✅ | ✅[^sb-snell] | ❌ | 未确认 | ✅ | ❌ | ✅ | 未确认 | ❌ | 未确认 | ✅ |
| — | Snell v6 | ✅[^mh-sn6] | ✅[^sb-snell] | ❌ | 未确认 | ✅[^s-sn6] | ❌ | 未确认 | 未确认 | ❌ | 未确认 | ✅[^mx-fork] |

### 矩阵脚注与依据来源

[^s-udp]: **Surge 6 VLESS + XUDP**：Surge 手册注明 VLESS 原生支持 REALITY、Vision、VLESS Encryption 与 XUDP，其中 XUDP 需 Surge iOS 6.0.0+ / Mac 6.12.0+。来源：https://manual.nssurge.com/policy/proxy.html
[^sb-enc]: **sing-box VLESS Encryption**：sing-box 官方 VLESS 出站规范中协议层仅固定无载荷加密（安全层依赖 TLS/REALITY），不包含 Xray 的 `vlessenc`（`encryption` 加密字符串）字段。来源：https://sing-box.sagernet.org/configuration/outbound/vless/
[^qx-enc]: **Quantumult X VLESS Encryption**：官方 `sample.conf` 仅支持 `method=none` + TLS/REALITY/Vision，不支持 Xray `vlessenc`。来源：https://github.com/crossutility/Quantumult-X/blob/master/sample.conf
[^ln-enc]: **Loon VLESS Encryption**：Loon 文档支持 VLESS + REALITY/Vision/XHTTP，未见 Xray `vlessenc` 支持；按任务背景与公开文档标记为不支持。来源：https://nsloon.app/docs/Node
[^hd-core]: **Hiddify 定制核心**：`hiddify-app` 使用定制版 `hiddify-sing-box` 并集成 Xray-core，支持 VLESS Encryption、XHTTP 等扩展特性。来源：https://github.com/hiddify/hiddify-app/releases
[^mx-fork]: **MeowX (`meowx-core`)**：基于 `mihomo` 深度 fork，继承 mihomo 的 VLESS/XHTTP/ENC/Hysteria2 能力并额外合并了 AnyTLS+REALITY、Snell v6 等补丁。来源：https://github.com/mmwx-group/meowx-core
[^s-grpc]: **Surge gRPC 限制**：Surge 官方文档指出 gRPC 传输仅映射到 VLESS 策略，Trojan 仅支持 TLS + 可选 WS / HTTPUpgrade（不支持 gRPC）。来源：https://manual.nssurge.com/policy/proxy.html
[^sb-xhttp]: **sing-box XHTTP**：上游 `SagerNet/sing-box` 在早期曾拒绝 PR #4326，后续开发分支/版本（1.14/1.15 周期）引入了 `feat(xhttp): add XHTTP transport`，但尚未见支持 `downloadSettings` 上下行分离；生产订阅需按客户端版本号谨慎判断（建议 1.14/1.15 以下不下发 XHTTP，#12 一律不下发）。来源：https://github.com/SagerNet/sing-box/releases
[^eg-xhttp]: **Egern XHTTP**：Egern 原生 YAML 代理文档列出了 VLESS（含 REALITY/Vision）、Hysteria2、Snell（v4）、SS2022、AnyTLS，未原生支持 XHTTP。来源：https://egernapp.com/
[^mh-split]: **mihomo XHTTP 上下行分离**：mihomo 已支持 `network: xhttp` 与 `xhttp-opts`，但是否完整支持 `download-settings` 上下行分离依具体版本与配置写法而定，建议 M7 实测后再放开或仅下发单通道 XHTTP。来源：https://wiki.metacubex.one/config/proxies/vless/
[^ln-split]: **Loon XHTTP 上下行分离**：Loon v3.5.2+ 单节点文档明确包含 `xhttp-download-path`、`xhttp-download-alpn` 等独立下行参数。来源：https://nsloon.app/docs/Node
[^st-split]: **Stash XHTTP 上下行分离**：Stash 官方文档明确指出 `xhttp-opts` 支持 `mode`（`stream-one`/`stream-up`/`packet-up`）及独立的 `download-settings`。来源：https://stash.wiki/proxy-protocols/proxy-types
[^s-ss22]: **Surge SS2022**：Surge 官方文档明确列出 `2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`（支持 `serverKey:userKey`），未明确列出 `2022-blake3-chacha20-poly1305`，标为 `⚠️` 待实测确认。来源：https://manual.nssurge.com/policy/proxy.html
[^xr-hy2]: **Xray-core Hysteria2**：Xray-core 在 2025–2026 版本（参考 Issue #5360）已原生集成 Hysteria2 入站/出站、端口跳跃与 `finalmask`（含 Salamander）。来源：https://github.com/XTLS/Xray-core/releases
[^qx-hy2]: **Quantumult X Hysteria2**：截至 2026 年底，Quantumult X 官方核心仍未原生支持 Hysteria2。来源：https://github.com/crossutility/Quantumult-X
[^ln-hy2]: **Loon Hysteria2**：Loon 支持常规 Hysteria2 节点，但社区反馈对复杂端口跳跃（Port Hopping）特性兼容有限。来源：https://nsloon.app/docs/Node
[^s-sal]: **Surge Salamander**：Surge Mac 6.4.3+ / iOS 6+ 支持 Hysteria2 `salamander-password`（与 `gecko-password` 互斥），且自动解析 URI 中的 `obfs=salamander`。来源：https://manual.nssurge.com/policy/proxy.html
[^s-hop]: **Surge Port Hopping**：Surge 支持 `port-hopping=1234;5000-6000` 与 `port-hopping-interval`（默认 30s），自动解析 URI 多端口。来源：https://manual.nssurge.com/policy/proxy.html
[^sb-any]: **sing-box AnyTLS**：自 `sing-box 1.12.0` 起原生支持 `type: "anytls"`。来源：https://sing-box.sagernet.org/changelog/
[^xr-any]: **Xray-core AnyTLS**：Xray-core 已集成 AnyTLS 协议（参考 Discussion #4387 及后续 PR）。来源：https://github.com/XTLS/Xray-core/discussions/4387
[^mh-anyr]: **mihomo AnyTLS + REALITY**：MetaCubeX 官方 Wiki 明确规定 AnyTLS **不能**与 REALITY 组合使用（建议用 ECH 或 ShadowTLS）。来源：https://wiki.metacubex.one/config/proxies/anytls/
[^xr-anyr]: **Xray-core AnyTLS + REALITY**：2026 年存在社区讨论与组合尝试，但非标准规范组合，订阅侧默认不下发给通用 Xray 客户端。来源：https://github.com/XTLS/Xray-core/discussions/4387
[^qx-anyr]: **Quantumult X AnyTLS + REALITY**：社区有提及新版本 `sample.conf` 中 AnyTLS 配置变体，但缺乏与 ZProxy 自研 AnyTLS+REALITY 的互通实测，标为 `⚠️`（M7 默认仍只发给 MeowX）。来源：https://github.com/crossutility/Quantumult-X/blob/master/sample.conf
[^mx-anyr]: **MeowX AnyTLS + REALITY**：`mmwx-group/meowx-core` 专门内置 AnyTLS + REALITY 补丁，是 ZProxy #24 组合的首选目标客户端。来源：https://github.com/mmwx-group/meowx-core
[^sb-snell]: **sing-box Snell**：自 `sing-box 1.14.0` 起引入 Snell，支持 `version: 5` 与 `version: 6`（含 `mode` 流量塑形，不含 v5 QUIC 模式）；v4 支持情况需核对 1.14+ 文档，标为 `⚠️`。来源：https://sing-box.sagernet.org/changelog/
[^mh-sn6]: **mihomo Snell v6**：`mihomo v1.19.34+` 合并了 Snell v6 出站与入站支持（含可选 `userkey`）。来源：https://github.com/MetaCubeX/mihomo/releases
[^s-sn6]: **Surge Snell v6**：Surge 6 原生支持 `version=6` 与 `mode=default|unshaped|unsafe-raw`。来源：https://manual.nssurge.com/policy/proxy.html

---

## 2. 订阅格式与客户端识别

### 2.1 各客户端订阅格式与特征

| 客户端 | 首选订阅格式 | 兼容格式 | 常见请求 `User-Agent` 特征 | 建议 `?target=` 值 |
|---|---|---|---|---|
| **mihomo**（Clash Verge Rev / FlClash / Clash Mi 等） | Clash Meta YAML（`proxies:`） | — | `clash-verge/...`、`ClashMetaForAndroid/...`、`FlClash/...`、`mihomo/...`、`clash.meta` | `clash` / `mihomo` |
| **MeowX**（Apple / `meowC`） | Clash Meta YAML（含 `anytls` + `reality-opts` 扩展） | — | 含 `MeowX` / `meowC`（**必须在通用 `clash`/`mihomo` 规则之前匹配**，防止误落入普通 mihomo 过滤掉 #24） | `meowx` |
| **Stash** | Clash Meta YAML（Stash 兼容绝大多数 mihomo 字段） | — | `Stash/...`（优先于通用 `clash` 匹配） | `stash`（或归入 `clash`） |
| **sing-box**（SFI / SFA / SFM） | sing-box JSON（`outbounds: [...]`） | — | `SFI/...`、`SFA/...`、`SFM/...`、`sing-box/...` | `singbox` |
| **Hiddify** | sing-box JSON 或 Base64 URI 列表 | Clash YAML | `Hiddify/...`、`HiddifyNext/...`（优先于 `clash`/`sing-box` 匹配） | `hiddify` / `singbox` |
| **Xray-core**（v2rayN / v2rayNG） | Base64 编码的通用 URI 列表（每行一条） | Xray JSON | `v2rayN/...`、`v2rayNG/...` | `uri` / `v2ray` |
| **Shadowrocket** | Base64 编码的通用 URI 列表 | Surge / Clash 部分兼容 | `Shadowrocket/...` | `shadowrocket` / `uri` |
| **Surge** | Surge `.conf`（`[Proxy]` 段或 Proxy List 片段） | 支持部分 URI 导入 | `Surge/...`、`Surge%20iOS/...`、`SurgeMac/...` | `surge` |
| **Quantumult X** | Quantumult X 节点列表（`[server_local]` 语法，每行一条） | 部分 URI | `Quantumult%20X/...`、`Quantumult X/...` | `qx` / `quanx` |
| **Loon** | Loon 节点列表（`[Proxy]` 语法，v3.5.2+ 含逗号/列表字段需双引号包裹） | 部分 URI | `Loon/...` | `loon` |
| **Egern** | Egern YAML（`proxies:` 结构，与 Clash YAML 键名有差异） | 部分 URI | `Egern/...` | `egern` |

### 2.2 请求参数与 UA 识别优先级建议（M7 实现参考）

1. **显式查询参数优先**：支持 `?target=<name>`（ZProxy 主参数）并兼容行业常见别名 `?flag=<name>`（如 V2Board / XBoard 生态约定）。
2. **UA 自动识别顺序（从专有到通用，避免误判）**：
   1. `meowx` / `meowc` → `meowx`（放行 AnyTLS + REALITY）
   2. `stash` → `stash`
   3. `hiddify` → `hiddify`
   4. `surge` → `surge`
   5. `quantumult` → `qx`
   6. `loon` → `loon`
   7. `egern` → `egern`
   8. `shadowrocket` → `shadowrocket`
   9. `sfi` / `sfa` / `sfm` / `sing-box` → `singbox`
   10. `v2rayn` / `v2rayng` → `uri`
   11. `clash` / `mihomo` / `flclash` → `clash`
   12. 兜底 → `uri`（Base64 通用分享链接列表）
3. **响应头约定**：所有格式统一附带 `subscription-userinfo: upload=<bytes>; download=<bytes>; total=0`（ZProxy 不做套餐限额，仅展示已用流量）与 `profile-update-interval: 24`。

来源：
- Sub-Store 客户端格式与 UA 适配：https://github.com/sub-store-org/Sub-Store
- Surge 外部节点列表与托管配置规范：https://manual.nssurge.com/others/managed-configuration.html
- Loon 节点配置规范：https://nsloon.app/docs/Node
- Quantumult X 配置样本：https://github.com/crossutility/Quantumult-X/blob/master/sample.conf

---

## 3. 各协议通用 URI 分享链接方案

> 所有示例中的 UUID、密钥、公钥、密码均为占位符；`#` 后的节点名称须做 URL 编码。

### 3.1 VLESS（`vless://`）

规范依据：XTLS/Xray-core Discussion #716（VLESS 分享链接标准提案）及 XHTTP / VLESS Encryption 扩展。
来源：https://github.com/XTLS/Xray-core/discussions/716

通用结构：
```text
vless://<uuid>@<host>:<port>?<query>#<name>
```

关键参数：
- `encryption`：`none`（默认）或 VLESS Encryption 客户端参数（如 `mlkem768x25519plus.native.0rtt.<key>`）
- `security`：`none` | `tls` | `reality`
- `type`：`tcp` | `ws` | `grpc` | `xhttp`
- `flow`：`xtls-rprx-vision`（仅 `type=tcp` 且 `security=tls|reality`）
- TLS：`sni`、`alpn`、`fp`（uTLS 指纹，如 `chrome`）
- REALITY：`sni`、`pbk`（x25519 公钥）、`sid`（shortId）、`spx`（spiderX，默认 `/`）、`fp`
- WS：`path`、`host`
- gRPC：`serviceName`、`mode`（`gun` | `multi`）
- XHTTP：`path`、`host`、`mode`（`auto` | `packet-up` | `stream-up` | `stream-one`）、`extra`（URL 编码的 JSON，用于携带 `downloadSettings`、`xmux` 等）

示例：
```text
# VLESS TCP + REALITY + Vision
vless://00000000-0000-0000-0000-000000000000@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLIC_KEY_PLACEHOLDER&sid=SHORT_ID&type=tcp#VLESS-Reality

# VLESS XHTTP + REALITY
vless://00000000-0000-0000-0000-000000000000@example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLIC_KEY_PLACEHOLDER&sid=SHORT_ID&type=xhttp&path=%2Fxhttp&mode=auto#VLESS-XHTTP

# VLESS TCP + Encryption (ENC)
vless://00000000-0000-0000-0000-000000000000@example.com:443?encryption=ENC_CLIENT_PARAM_PLACEHOLDER&security=none&type=tcp#VLESS-ENC
```

### 3.2 Trojan（`trojan://`）

通用结构：
```text
trojan://<password>@<host>:<port>?security=<tls|reality>&sni=<sni>&type=<tcp|grpc>&...#<name>
```
示例：
```text
trojan://PASSWORD_PLACEHOLDER@example.com:443?security=tls&sni=example.com&type=tcp#Trojan-TLS
trojan://PASSWORD_PLACEHOLDER@example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLIC_KEY_PLACEHOLDER&sid=SHORT_ID&type=grpc&serviceName=grpc_svc#Trojan-gRPC-Reality
```
来源：https://p4gefau1t.github.io/trojan-go/developer/url/ 、https://github.com/XTLS/Xray-core/discussions/716

### 3.3 VMess（`vmess://`）

事实标准为 V2RayN Base64 JSON 格式：将下述 JSON 做标准 Base64 编码后拼在 `vmess://` 后。
来源：https://github.com/2dust/v2rayN/wiki/分享链接格式说明(ver-2)

```json
{
  "v": "2",
  "ps": "VMess-WS-TLS",
  "add": "example.com",
  "port": "443",
  "id": "00000000-0000-0000-0000-000000000000",
  "aid": "0",
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "cdn.example.com",
  "path": "/vmess",
  "tls": "tls",
  "sni": "cdn.example.com"
}
```

### 3.4 Shadowsocks AEAD & SS2022（`ss://`）

规范依据：SIP002（旧版 AEAD）与 SIP022（Shadowsocks 2022）。
来源：https://shadowsocks.org/doc/sip002.html 、https://shadowsocks.org/doc/sip022.html

- **旧版 AEAD（SIP002）**：`userinfo` 为 `base64url_nopad("<method>:<password>")`：
  ```text
  ss://<BASE64(aes-256-gcm:PASSWORD_PLACEHOLDER)>@example.com:8388#SS-AEAD
  ```
- **SS2022（SIP022）**：方法名与 Base64 密钥直接明文 URL 编码（或整段 `method:key` Base64 编码；多用户 EIH 时密钥为 `<serverKey>:<userKey>`，单用户 chacha20 时仅为 `<userKey>`）：
  ```text
  # SS2022 AES 多用户（EIH）
  ss://2022-blake3-aes-128-gcm%3ASERVER_KEY_B64%3AUSER_KEY_B64@example.com:8388#SS2022-AES

  # SS2022 ChaCha20 单用户（独立端口，禁止拼冒号）
  ss://2022-blake3-chacha20-poly1305%3AUSER_KEY_32B_B64@example.com:20001#SS2022-ChaCha20
  ```

### 3.5 Hysteria2（`hysteria2://` / `hy2://`）

规范依据：Hysteria 2 官方 URI Scheme。
来源：https://v2.hysteria.network/docs/developers/URI-Scheme/

通用结构：
```text
hysteria2://<password>@<host>:<port>[/<extra>]?[key=value]&...#<name>
```
关键参数：
- `obfs=salamander`、`obfs-password=<psk>`（开启 Salamander 混淆时）
- `sni=<sni>`、`insecure=1|0`、`pinSHA256=<hash>`
- 端口跳跃：标准规范在端口位置写多端口（如 `example.com:443,20000-50000`），部分客户端同时兼容查询参数 `mport=20000-50000`（建议优先遵循官方 `host:port` 或按客户端实测确认）。

示例：
```text
hysteria2://PASSWORD_PLACEHOLDER@example.com:443?sni=example.com&obfs=salamander&obfs-password=OBFS_PSK_PLACEHOLDER&mport=20000-50000#Hy2-Node
```

### 3.6 AnyTLS（`anytls://`）

参考规范：AnyTLS 分享链接格式（仿照 Hysteria2 URI）。
来源：https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md

通用结构：
```text
anytls://<password>@<host>:<port>/?sni=<sni>&insecure=0#<name>
```
- **AnyTLS + REALITY（#24）**：无跨客户端通用 URI 标准；MeowX 通过 Clash YAML 格式下发（`type: anytls` + `reality-opts`），不走通用 `uri` 订阅。

### 3.7 Socks5（`socks5://` / `socks://`）

```text
socks5://<username>:<password>@<host>:<port>#Socks5-Node
# 部分旧客户端（如 Shadowrocket）使用 base64(user:pass) 形式：socks://<BASE64(user:pass)>@<host>:<port>#Socks5-Node
```

### 3.8 Snell

- **无官方通用 URI 标准**。Snell 节点不输出到 Base64 URI 订阅，仅在支持它的专用格式订阅中输出：
  - Surge `.conf`：`Node = snell, example.com, 7177, psk=PSK_PLACEHOLDER, version=6, mode=default`
  - Clash / mihomo YAML：`type: snell`, `psk`, `version: 4|5|6`, `obfs-opts`
  - sing-box JSON（1.14+）：`"type": "snell"`, `"version": 5|6`, `"psk"`, `"mode"`

---

## 4. XHTTP 上下行分离（#12）的服务端形态与建模建议

来源：
- XTLS/Xray-core Discussion #4113（*XHTTP: Beyond REALITY*）：https://github.com/XTLS/Xray-core/discussions/4113
- XTLS/Xray-core Discussion #4118（`downloadSettings` 上下行分离配置）：https://github.com/XTLS/Xray-core/discussions/4118
- Xray-core 源码 `transport/internet/splithttp/hub.go`：https://github.com/XTLS/Xray-core/blob/main/transport/internet/splithttp/hub.go

### 4.1 工作原理与会话关联机制

1. **`downloadSettings` 仅是客户端配置**：客户端在主 `xhttpSettings.extra.downloadSettings` 中指定下行连接目标（地址、端口、安全层如 REALITY、`path` 等）。
2. **会话 ID 匹配**：
   - 客户端发起一次代理连接时，生成一个随机 `sessionId`（UUID），并将其编入 URL 路径（如 `/<path>/<sessionId>`）。
   - 上行方向（`POST`，`stream-up` 或 `packet-up`）发往主路径（例如 CDN → Nginx → 服务端）；
   - 下行方向（`GET`，`stream-down`）发往 `downloadSettings` 指定的路径（例如直连 VPS 的 REALITY 端口）。
3. **服务端必须汇聚到同一个 XHTTP 入站实例（Same Inbound）**：
   - 在 Xray-core `transport/internet/splithttp/hub.go` 中，会话映射表（`sessions`）属于**单个 XHTTP Listener 实例**内部。
   - 因此，**两个彼此独立的 Xray XHTTP 入站无法共享 Session ID**；上行（CDN/Nginx）和下行（REALITY）两路流量最终必须落到**同一个 XHTTP 后端入站**（同 `path`、同用户 UUID），由该入站的 `hub.go` 按 `sessionId` 将 `POST` 与 `GET` 拼成一条完整双向流。

### 4.2 服务端典型拓扑（上行 CDN + 下行 REALITY）

```text
上行 (POST): Client ──TLS──▶ CDN ──TLS──▶ Nginx/Caddy (HTTP/2 回源) ──┐
                                                                      ▼
                                                     [同一 Xray VLESS+XHTTP(none) 入站]
                                                     (监听 127.0.0.1:<port> 或 UDS)
                                                                      ▲
下行 (GET):  Client ──────REALITY──────▶ REALITY 入口 (dest/fallback) ─┘
```

> 注：如果 REALITY 入口本身就是该 Xray 实例上的前置入站（通过 `fallbacks` / `dest` 指向内部 XHTTP 明文监听），或直接由外部反代/端口转发至该监听，都能满足「两路汇聚到同一 XHTTP Listener」。

### 4.3 对 Nginx / CDN 反代的要求

1. **必须使用 HTTP/2 回源（推荐 `grpc_pass` 或 `proxy_http_version 2` / h2c）**：Xray 官方明确指出 Nginx HTTP/1.1 `proxy_pass` 在流式早响应、大体积分块上传时会缓冲或截断连接，导致 XHTTP 断流。
2. **关键 Nginx 参数**：
   - `client_max_body_size 0;`（禁止限制流式 POST 请求体大小）
   - `grpc_read_timeout 315s;` / `grpc_send_timeout 5m;`（维持长连接不提前超时）
   - `grpc_buffering off;` / 禁用请求缓冲，保证低延迟实时转发
   - **完整透传 URI 路径与 Query**（不可改写 `/<path>/<sessionId>/<seq>`）
3. **CDN 要求**：CDN 需支持回源 HTTP/2 或流式传输，且不能缓存或合并代理路径下的 `GET`/`POST` 请求；`packet-up` 模式对不支持流式上传的 CDN（如部分免费 CDN 节点）兼容性最好。

### 4.4 ZProxy 推荐建模方式

不建议在 Agent 里为 #12 发明一种独立的「双监听黑盒入站」协议，推荐**复用现有原子入站 + 订阅层组合**：
1. **数据面（Agent）**：
   - 节点上创建 1 个 **VLESS + XHTTP + `security=none`** 入站（监听 `127.0.0.1:<port>`，专供 Nginx/Caddy 与前置 REALITY 回落复用）；
   - 节点上另有 1 个 **REALITY 入口**（可复用已有 443 端口的 VLESS+REALITY 入站，配置回落路径指向上述本地 XHTTP 端口，或由用户外部反代完成）。
2. **订阅面（Master）**：
   - 在入站配置或订阅扩展元数据中增加可选字段 `download_settings`（指向同节点的 REALITY 地址/端口/公钥/shortId/SNI）与 `cdn_host`（上行 CDN 域名）；
   - 订阅生成器针对支持 #12 的客户端（Xray-core、Stash、Loon）自动拼装 `extra.downloadSettings`，其他客户端仅下发普通单通道节点或跳过。

---

## 5. Snell v6 调研结论

来源：
- Surge 官方 Snell 知识库：https://kb.nssurge.com/surge-knowledge-base/release-notes/snell
- Surge 官方代理策略手册（Snell 章节）：https://manual.nssurge.com/policy/proxy.html
- mihomo Releases：https://github.com/MetaCubeX/mihomo/releases
- sing-box Changelog：https://sing-box.sagernet.org/changelog/

1. **发布状态**：官方**已正式发布** `snell-server v6.0.0`。
2. **官方下载地址**：
   - `https://dl.nssurge.com/snell/snell-server-v6.0.0-linux-amd64.zip`
   - `https://dl.nssurge.com/snell/snell-server-v6.0.0-linux-aarch64.zip`
   - `https://dl.nssurge.com/snell/snell-server-v6.0.0-linux-i386.zip`
   - `https://dl.nssurge.com/snell/snell-server-v6.0.0-macOS-arm64.zip`
3. **协议与配置格式变化**：
   - 引入**部署级协议多样性（Deployment-Level Protocol Diversity）**：服务端与客户端直接从 PSK 派生流量塑形特征，无需再手配 `obfs=http|tls`。
   - **移除 QUIC Proxy Mode**（v5 曾提供，v6 不再支持）。
   - 新增 `mode` 参数（两端必须一致）：
     - `mode = default`：默认，启用 AES 加密 + PSK 派生流量塑形；
     - `mode = unshaped`：关闭流量塑形、保留 AES 加密（约提升 10% 吞吐，类似 v3 行为）；
     - `mode = unsafe-raw`：明文转发，仅用于内网隧道或调试。
   - 独立服务端 `snell-server.conf` 示例：
     ```ini
     [snell-server]
     listen = 0.0.0.0:7177
     psk = YOUR_RANDOM_PSK_HERE
     mode = default
     ```
4. **与 v4 / v5 的兼容性**：
   - `snell-server v5` **向后兼容 v4 客户端**。
   - `snell-server v6` 因协议帧结构变更与模式调整，**不向后兼容 v4/v5 客户端**，服务端与客户端必须显式匹配 `version = 6` 与相同的 `mode`。
5. **支持 Snell v6 的客户端**：
   - 已确认支持：**Surge 6**、**sing-box `1.14.0+`**、**mihomo `v1.19.34+`**、**MeowX (`meowx-core`)**。
   - 不支持：Xray-core、Quantumult X、Hiddify。
   - 其余客户端（Shadowrocket、Loon、Stash、Egern）：截至调研日未找到官方明确声明支持 v6，标为「未确认」（M7 订阅中 Snell v6 仅发给已确认支持的 4 类客户端）。

---

## 6. SS2022 `2022-blake3-chacha20-poly1305` 多用户确认

来源：
- SIP022 规范：https://shadowsocks.org/doc/sip022.html
- SIP023（Extensible Identity Headers, EIH）规范：https://shadowsocks.org/doc/sip023.html
- sing-box Shadowsocks 文档：https://sing-box.sagernet.org/configuration/inbound/shadowsocks/

1. **规范结论**：**不支持**。SIP023（EIH）的多用户身份头机制明确依赖 **AES 分组密码**（对 `BLAKE3(iPSK)` 做 AES-ECB 加密）逐层传递 `iPSK` 与 `uPSK`，因此仅适用于 `2022-blake3-aes-128-gcm` 和 `2022-blake3-aes-256-gcm`；`2022-blake3-chacha20-poly1305` 在规范层面不支持 EIH。
2. **主流服务端现状**：`sing-box`、`sing-shadowsocks`、`Xray-core` 均拒绝或不支持对 `2022-blake3-chacha20-poly1305` 启用多用户 EIH。
3. **ZProxy 方案与客户端侧注意事项**：
   - ZProxy 草案中「`2022-blake3-chacha20-poly1305` 按每用户独立端口（复用 Snell 端口分配机制）」是正确的落地方式。
   - **客户端侧注意事项**：
     1. 密码字段**只能填单个 32 字节 Base64 密钥**（`userKey`），**切勿**像 AES-2022 那样拼成 `serverKey:userKey`，否则客户端会误走 EIH 路径并报错/无法连接。
     2. SIP022 强制校验时间戳防重放（窗口 ±30 秒），客户端与服务端时钟须同步（NTP）。
     3. Surge 官方文档目前明确列出的是 `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm`，对 `chacha20` 支持需实测确认（M7 可先仅对已确认支持的客户端下发或实测后放开）。
