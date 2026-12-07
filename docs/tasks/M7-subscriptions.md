# 任务单 M7：订阅输出（多格式、客户端过滤、中转入口）

执行会话：T6。先读：
- `docs/DESIGN.md` §6；
- `docs/design/client-matrix.md`（§1 支持矩阵、§2 格式与 UA 识别、§3 URI 方案）；
- `docs/design/extensions.md` §2.2「订阅」一段（中转入口进订阅）；
- `docs/design/protocol-contract.md`（各协议 settings 字段）；
- `internal/master/store/relay.go` 的 `ListRelayEntriesForInbounds`（F1b 为本任务准备的）。

规则：
- **不改 `internal/wire/`、`web/`。** 新迁移用当时下一个空闲编号（写之前 `ls migrations/sqlite/`）。
- **范围**：本单只做**已落地**的协议：Socks5、SS2022（aes 多用户 / chacha20 每用户端口）、Shadowsocks AEAD、VLESS（TCP/WS/gRPC × TLS/REALITY/Vision）、Trojan、VMess、AnyTLS（TLS / REALITY）、Hysteria2（含 Salamander、端口跳跃）。
  - X2（XHTTP、VLESS ENC）、M6（Snell）、E4（证书引用）落地后另开小单补上。生成器要按「每协议一个文件」组织，方便后补。
  - E4 正在开发，`cert_ref` 已有时直接用证书的域名推导 SNI；没有就沿用入站里的 `server_name`。

## 1. 代码结构
- 新包 `internal/master/subscription`：
  - `model.go`：中间模型 `Node{Name, Server, Port, Protocol, ...各协议参数}`。由「用户 × 启用的入站 × 入口（直连 / 各中转）」展开得到，与输出格式无关；
  - `build.go`：从 store 读数据展开 `[]Node`。只读查询放 `store`（SQL 只能在 store），一次请求的查询次数与入站数无关（不要 N+1）；
  - `capability.go`：「客户端 × 协议组合」支持表，**按 client-matrix §1 逐格写**，`未确认` 一律当不支持；带单元测试，逐行核对矩阵；
  - `render_uri.go`、`render_clash.go`（mihomo / Stash / MeowX 共用，差异用选项）、`render_singbox.go`、`render_surge.go`；
  - `detect.go`：`target` / `flag` 参数和 UA 识别，顺序严格按 client-matrix §2.2。
- 本单输出的 target：`uri`、`shadowrocket`（URI 列表）、`v2ray`（= uri）、`clash` / `mihomo`、`stash`、`meowx`、`singbox`、`hiddify`（= singbox）、`surge`。
  - `qx`、`loon`、`egern` 本单不做。请求这些 target 时回退到 `uri`，响应头加 `X-ZProxy-Fallback: uri`。

## 2. 展开规则
- 只包含：用户启用、入站启用、节点启用，且该用户被分配到该入站的组合（沿用现有「用户 ↔ 入站」关系）。
- **入口**：
  - 直连：地址用节点 `address`，端口用入站端口（SS2022 chacha20 用该用户的 `user_ports` 端口）；
  - 中转：按 extensions §2.2。地址用中转节点的 `address`，端口用中转监听端口；其余参数沿用落地入站。中转入口停用，或中转节点停用的，不输出。Hysteria2 经中转时不下发端口跳跃参数。
  - 用户级开关 `sub_entries`：`direct` | `relay` | `both`，默认 `both`。新迁移给 `users` 加这一列，`PUT /api/users/{id}` 支持修改。
- **名称**：
  - 设置项 `sub.name_template_direct` 默认 `{node} · {protocol}`，`sub.name_template_relay` 默认 `{relay} → {node} · {protocol}`；
  - 可用变量：`{node}`、`{relay}`、`{protocol}`、`{inbound}`（入站备注）、`{port}`；
  - 重名时追加 ` #2`、` #3`。
- **排序**：按节点排序字段（没有就按 id），同节点内直连在前、中转在后，再按入站 id。
- **REALITY**：输出公钥、short_id（取第一个）、SNI（取 `server_names` 第一个）、指纹默认 `chrome`。
- **TLS**：自签证书（入站标记了自签，或 E4 证书 `source=selfsigned`）时：
  - Hysteria2 输出 `pinSHA256`（URI）/ 对应字段；
  - 其他协议输出 `allowInsecure` / `skip-cert-verify`，并在生成日志里 debug 记一条。
- **过滤**：用 capability 表剔除目标客户端不支持的组合。被剔除的不报错，在预览接口里列出原因。

## 3. 接口
- **`GET /sub/{token}`**（不需要登录）：
  - 参数 `target`（别名 `flag`）；没有时按 UA 识别；
  - 响应头：
    - `subscription-userinfo: upload=<上行字节>; download=<下行字节>; total=0`；
    - `profile-update-interval: 24`；
    - `content-disposition: attachment; filename*=UTF-8''<站点名>`；
    - `cache-control: no-store`；
  - 令牌不存在、用户停用都返回 404，响应体不区分两者；
  - **令牌不得出现在日志里**：访问日志和错误日志中显示为 `***`，检查 D2 的 nginx 访问日志格式（`/sub/` 路径脱敏，可以用 `map` 改写），以及主控的请求日志中间件；
  - 限流：每个令牌每分钟最多 30 次，超过返回 429；
  - 记录每个用户最近一次拉取的时间、IP、UA、target（新迁移加表 `sub_fetches`，每个用户只保留最近 20 条），不写审计。
- **`GET /api/users/{id}/subscription`**（需要登录）：
  - 返回订阅地址（`public_url` + `base_path` + `sub/<token>`），以及各 target 的直达链接；
  - 带 `?target=x&preview=1` 时返回 `{nodes: [{name, entry: "direct"|"relay", relay_node, protocol, included: bool, reason}], content: "<渲染结果>"}`，给前端做订阅预览；
  - 返回最近拉取记录。
- **`GET /api/subscription/targets`**：target 列表（名称、显示名、是否本版已实现）。
- 重置令牌接口已有（`reset-sub-token`），确认它会让旧令牌立即失效。

## 4. 测试
- **单元测试**（`-race`）：
  - 每种 target × 每种协议组合的 golden 文件（`testdata/golden/<target>/<case>.txt`），带 `-update` 开关重新生成；
  - URI 编码细节：名称、`#` 片段、IPv6 地址加方括号、参数转义；
  - UA 识别：client-matrix §2.2 每一条，外加大小写和带版本号的写法；
  - capability：每个被过滤的组合有对应原因；
  - 展开规则：停用 / 中转 / `sub_entries` / chacha20 每用户端口 / 重名；
  - 令牌日志脱敏；限流。
- **`scripts/dev/e2e-m7.sh`**（测试环境有锁）：
  - 建全部已落地协议的入站各一个，再给其中两个加中转入口（用 dev agent2）；
  - 拉取订阅，交给**真实客户端**解析并连通，客户端版本写死成当前最新稳定版：
    - mihomo：用 clash 输出逐个节点做 HTTP 下载（`url-test` 或分别指定节点），全部能通；
    - sing-box：用 singbox 输出，同样逐个节点连通；
    - URI：用 sing-box 或 Xray 能解析的方式验证（说明具体用什么），至少 VLESS REALITY、SS2022、Trojan、Hysteria2 四条能连通；
    - Surge：无法运行，只比对 golden；
  - 中转节点那几条也要连通；
  - 404、429、`sub_entries=direct` 时不含中转条目。
- 只跑 e2e-m7，外加 e2e-f1b（因为读了中转数据）。

## 5. 交付
按 AGENTS.md §4 格式交付。另外附上：
- 每个 target 的输出样例（脱敏）；
- 实际验证用的客户端版本；
- 给前端的字段说明（交给 T2：用户详情的订阅卡片、预览、拉取记录、`sub_entries` 开关）；
- 补 X2 / M6 / E4 时需要改哪些文件的清单。
