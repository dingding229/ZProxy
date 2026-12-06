# 任务单 R1：客户端支持矩阵与订阅格式调研（只出文档）

## 背景
订阅（M7）要按客户端自动过滤不支持的协议组合（例如 VLESS ENC 不发给 sing-box、Quantumult X、Loon；AnyTLS + REALITY 只发给 MeowX）。本任务调研并写出这张矩阵和各客户端的订阅格式要点，**只写文档，不改任何代码**。

## 1. 范围
协议组合：`docs/design/protocol-contract-draft.md` §1 的全部行（VLESS 的 TCP/WS/gRPC/XHTTP × TLS/REALITY/Vision/ENC、XHTTP 上下行分离、Trojan、VMess、Shadowsocks AEAD、SS2022 aes/chacha20、Hysteria2（含 Salamander 混淆、端口跳跃）、AnyTLS + TLS / REALITY、Socks5、Snell v4/v5/v6）。

客户端（每个写明调研时的最新版本号）：mihomo（Clash Meta 内核，及 Clash Verge Rev / FlClash 等用它的 GUI）、sing-box（及 SFI/SFA/SFM）、Xray-core（v2rayN / v2rayNG）、Shadowrocket、Surge、Quantumult X、Loon、Stash、Hiddify、Egern、MeowX（用户点名的客户端，确认它是什么、支持什么）。

## 2. 产出：`docs/design/client-matrix.md`
1. **支持矩阵**：行 = 协议组合，列 = 客户端；格子写 ✅ / ❌ / ⚠️（部分支持，写明限制，例如「只支持 v3」「不支持 UDP」「需要某版本以上」）。每个结论附**来源链接**（官方文档、源码文件、release notes），没有找到依据的写「未确认」，不要猜。
2. **订阅格式**：每个客户端用哪种订阅格式（Clash YAML、sing-box JSON、Surge/Loon/QX 的 conf 段、通用 base64 URI 列表），以及如何从请求识别客户端（User-Agent 特征、常见约定的 `?target=` / `?flag=` 参数）。
3. **URI 方案**：各协议组合的分享链接格式（vless://、trojan://、vmess://（base64 JSON）、ss://（SIP002 / SIP022）、hysteria2://、anytls://、snell 是否有通用 URI 等），列出参数名和示例（密钥、UUID 用占位符）。
4. **XHTTP 上下行分离（#12）的服务端形态**：根据 Xray 的 XHTTP 文档说明：上行经 CDN、下行走 REALITY 时，服务端需要几个入站、它们之间怎么关联（同一入站的不同监听？`downloadSettings` 只是客户端配置？会话 ID 如何匹配），以及对 nginx/CDN 反代的要求。给出我们系统里推荐的建模方式。
5. **Snell v6**：官方是否已发布 v6，snell-server 下载地址、配置格式变化、与 v4/v5 客户端的兼容性；哪些客户端支持 v6。
6. **SS2022 chacha20-poly1305 多用户**：确认 SIP022 规范和主流服务端（sing-box、Xray）是否支持该方法的多用户（EIH）；不支持的话，客户端侧有没有需要注意的点。

## 3. 规则
- 只写 `docs/design/client-matrix.md`，不改其他文件，不运行 scripts/dev/*。
- 每条结论有来源；版本号和日期写清楚，方便以后更新。
- 完成后简要回报文档要点（矩阵里 ❌ / ⚠️ 的关键项、#12 的结论、Snell v6 的结论）。
