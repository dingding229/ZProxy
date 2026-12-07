# 任务单 E2-0：出站与分流 spike（只做验证和设计草案，不接入产品）

背景：
- `docs/design/extensions.md` §3（E2 出站与分流）。
- 内核里所有引擎（自研协议、Xray 内嵌、Hysteria2）的流量都汇入 `internal/core/router` → `core.Outbound`（`internal/core/core.go`，目前只有 `outbound/direct`）。
- E2 要在这一层加多种出站和路由规则。本 spike 回答「怎么做最稳、代价多大」，结论交给 Claude 写契约。

规则：
- **不改 `internal/wire/`、`internal/core/core.go`、`internal/core/router/`、`web/`，不接入主控。**
- spike 代码放 `internal/core/outbound/spike/`（或 `_spike` 目录），可以在交付后删除。
- 测试用 `scripts/dev/go.sh`。需要 e2e 环境的部分写成独立脚本 `scripts/dev/spike-e2-*.sh`，容器名 `zproxy-spike-*`，同样受测试环境锁约束。

## 1. 要验证的问题
1. **借用 Xray outbound 当拨号器**：
   - 在不启动完整 Xray 路由的前提下，用 Xray 的 outbound handler 实现 `core.Outbound` 的 `DialTCP` / `ListenPacket`（UDP）。做法参照 X0 嵌入入站的方式：最小 Instance，自定义 feature。
   - 至少验证这四种：**vless**（tcp + reality）、**shadowsocks**（aes-256-gcm）、**socks**、**wireguard**（WARP 用，可以用一个本地 wireguard 服务端容器代替真实 WARP）。
   - 每种都要跑：TCP 5 MB 往返、UDP DNS、并发 200 连接、关闭后无 goroutine 泄漏（用 goleak 或运行时计数）。
2. **体积**：引入这些 outbound 后，`zproxy-agent` 二进制增加多少（amd64 / arm64）。
3. **性能**：经 vless reality 出站链到另一个本机入站时，单连接吞吐和 CPU 占用，与直连对比。
4. **路由匹配引擎**：
   - 评估三种方案：
     - (a) 复用 Xray 的 router 条件匹配代码（`app/router` 的 condition），只拿匹配器；
     - (b) 自己写：域名 full / suffix / keyword / regexp 用 trie 加 Aho-Corasick，IP CIDR 用排序区间二分；
     - (c) 其他成熟库（需列出许可证）。
   - 每种方案在 10 万条 geosite 域名、2 万条 CIDR 下测：内存占用、构建时间、单次匹配耗时。给出推荐。
5. **geoip / geosite 数据**：
   - 比较 v2fly `geosite.dat` / `geoip.dat` 与 Loyalsoldier 增强版的体积、更新频率、许可证；
   - Agent 只加载规则里用到的分类时，内存能省多少；
   - 主控下发数据文件的推荐方式：按版本哈希，Agent 本地缓存。
6. **嗅探**：路由按域名匹配时，客户端可能发来的是 IP。评估复用 Xray 的 sniffer（TLS SNI、HTTP Host、QUIC），代价多大、对吞吐的影响多大。
7. **WARP 注册**：说明免费 WARP 账户注册需要调用哪些 Cloudflare 接口、得到哪些参数（私钥、地址、reserved、端点）。**只写文档，不要实际注册账户。**

## 2. 产出
- `docs/design/e2-outbound-spike.md`：每个问题的结论、数据、推荐方案；以及一份**契约草案**（wire 里 Outbound / Route 的结构体草稿，不要写进 wire.go），覆盖：
  - 出站类型：direct、block、socks5、http、node、wireguard；
  - 路由条件：inbound tag、user id、network、端口、域名四类、IP CIDR、geoip、geosite；
  - 嗅探开关；
  - 数据文件版本。
- spike 代码和测试（标注可删除）。
- 按 AGENTS.md §4 格式回报，「偏离与问题」里列出所有不确定的点。
