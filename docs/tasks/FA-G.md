# FA-G：v1.0.0 发布前最终审核报告（内核路由与协议）

- **审核基线**：`/Volumes/SSD/项目/ZProxy/.wt/w15`（`int19` @ `2b52c14`）
- **审核范围**：`internal/core/**`（除 `internal/core/proto/socks5`）、`router`、`dns`（含 `internal/core/outbound/direct`、`internal/core/router/matcher.go`，并延伸核查 `internal/agent/forward/dns.go`、`internal/agent/snell/audit_dns.go`）、访问控制 `strict` 模式
- **审核方式**：逐文件全量只读细读（47 个 `internal/core` 源码文件 + 2 个 Agent DNS 源码文件），全量 `slog` 日志调用核查，不改产品代码、不提交 git

---

## 一、发现汇总

| 编号 | 严重度 | 位置 | 概要 |
|---|---|---|---|
| FA-G-01 | **高** | `internal/core/router/access_rules.go:180-205` | `MatchPreSniffBlock` 在目标为 IP 时忽略更高优先级的非阻断域名规则，导致绕过优先级误拦截 |
| FA-G-02 | **中** | `internal/core/outbound/direct/direct.go:156-188`、`internal/core/router/matcher.go:435-468` | 自定义多 DNS 服务器在 UDP 查询下永不回退到备用服务器 |
| FA-G-03 | **中** | `internal/core/outbound/manager/manager.go:403-431` | `checkOneHealth` 硬编码探测 IPv4 `1.1.1.1:443`，导致 `ipv6_only` 直连出站永久标红 |
| FA-G-04 | **中** | `internal/core/proto/ss2022/ss2022.go:460,493,522`、`chacha20.go:175,209,229,253,310` | `ss2022.New` 未兜底 `env.Logger == nil` 存在 nil pointer panic 风险；`chacha20` TCP 协程缺少 `recover` |
| FA-G-05 | **中** | `router/tcp.go:136`、`router/udp.go:212,555-560`、`outbound/manager/manager.go:424-430,490-493`、`hysteria2/hysteria2.go:376-393` | 关键故障路径日志不足：缺 `inbound`/`user_id`/`dst` 字段，或折叠错误类别后未记录底层 `err` |
| FA-G-06 | **低** | `internal/core/router/geodata.go:340-344` | `parseCIDRMsg` 对 IPv4-mapped IPv6 CIDR 未按 `-96` 折算掩码位，会静默丢弃 |
| FA-G-07 | **低** | `internal/core/proto/anytls/session.go:563-567` | `enqueueFIN` 在 `finCh` 队列满（256）时静默丢弃 `CmdFIN`，无日志 |
| FA-G-08 | **低** | `internal/core/router/router.go:170-176, 494-502` | `ruleHits` map 永不淘汰已删除规则 ID；`SetTCPTimeout` 无并发保护 |
| FA-G-09 | **低** | `internal/core/outbound/direct/direct.go:139-143, 281` | DNS 缓存键未做大小写/尾点归一化；非法 `SendThrough` 被静默忽略 |
| FA-G-10 | **低** | `internal/agent/forward/dns.go:114-127, 226-326` | 端口转发 `DNSCache.UpdateOutbound` 缺少 `cacheGen`，在途单飞查询可回填旧配置缓存 |

> **敏感信息日志专项结论**：全量核查 `internal/core/**` 所有 `.Debug/.Info/.Warn/.Error` 调用点及 `xray/log.go`（含 UUID 正则脱敏与 `password` 整行脱敏），**未发现令牌、密码、私钥或 UUID 泄露**。

---

## 二、逐条详情

### FA-G-01（高）：`MatchPreSniffBlock` 在原始目标为 IP 时忽略更高优先级的非阻断域名规则，导致误拦截

- **文件:行**：`internal/core/router/access_rules.go:180-205`（调用点 `internal/core/router/tcp.go:89-95`）
- **触发条件**：
  1. 管理员配置了按优先级生效的访问控制规则：
     - 规则 1（优先级 1）：`domain = "allowed.example"`，动作 `log`（非阻断/放行并记录）；
     - 规则 2（优先级 2）：`port = "443"`（或 `ip_cidr = "198.51.100.0/24"`），动作 `block`。
  2. 客户端以 **IP 目标** 连接 `198.51.100.1:443`，并在首包 TLS ClientHello 中携带 `SNI = "allowed.example"`。
- **后果**：
  - `tcp.go:90` 在 `sniffTCP` 之前调用 `ar.MatchPreSniffBlock(meta.UserID, "", "198.51.100.1", 443)`。
  - `MatchPreSniffBlock` 仅在遇到更高优先级的 `MatchProtocol` 非阻断规则时中止前置阻断（`access_rules.go:190-196`）；遇到规则 1（`MatchDomain`）时因当前 `dom == ""`，`r.matches` 返回 `false` 并继续向下扫描，命中规则 2（`block`）并直接拒绝连接。
  - 正常嗅探后 `evalTCPAccessRules` 本会将 `matchDom` 设为 `sniffedDomain` 并先命中高优先级规则 1，前置阻断破坏了访问控制规则优先级语义，导致合法连接被误拦截。
- **建议修法**：
  - 在 `MatchPreSniffBlock` 中，当 `dom == ""`（原始目标为 IP）且遍历到适用于该用户的 `domain` / `domain_suffix` / `domain_keyword` 规则、且 `r.spec.Action != wire.AccessRuleActionBlock` 时，同 `MatchProtocol` 一样直接 `return wire.AccessRuleSpec{}, false`，推迟到嗅探完成后统一求值。

---

### FA-G-02（中）：自定义多 DNS 服务器在 UDP 查询下永不回退到备用服务器

- **文件:行**：
  - `internal/core/outbound/direct/direct.go:156-188`（`buildResolver`）
  - `internal/core/router/matcher.go:435-468`（`buildRouteResolver`）
- **触发条件**：
  - 节点配置了多个自定义 DNS 服务器（例如 `["1.1.1.1", "8.8.8.8"]`），且第一个 DNS 服务器宕机、被防火墙丢包或不可达。
- **后果**：
  - `buildResolver` / `buildRouteResolver` 构造的 `net.Resolver{PreferGo: true, Dial: ...}` 在 `Dial` 回调中每次都固定从 `addrs[0]` 开始遍历。
  - Go 纯 Go DNS 解析器默认使用 `network = "udp"`；对 UDP 而言，`dialer.DialContext(ctx, "udp", addrs[0])` 仅执行内核 `connect()`，即使远端不可达也立刻返回 `err == nil`，因此 `for` 循环永远在 `addrs[0]` 返回，`addrs[1:]` 备用服务器在 UDP 场景下成为死代码。
  - 当主 DNS 故障时，直连解析、`ip_if_non_match` 路由解析、以及严格模式下代理出站 `ip_cidr` 预检解析（`ResolveProxyAddr`）全部超时失败；在严格模式下会进一步触发 fail-closed 拒绝所有带 `ip_cidr` 规则用户的代理连接。
  - （对比：`internal/agent/forward/dns.go:344-355` 已使用 `rr.Add(1)` 轮询起始下标，重试时可切到备用服务器。）
- **建议修法**：
  - 在 `direct.buildResolver` 与 `router.buildRouteResolver` 中至少引入 `atomic.Uint64` 轮询起始下标（配合 Go `net.Resolver` 自身重试或对失败上游的短冷却），使主 DNS 丢包时能实际切换到备用 DNS。

---

### FA-G-03（中）：出站健康检查硬编码 IPv4 `1.1.1.1:443`，导致 `ipv6_only` 直连出站永久被判不健康

- **文件:行**：`internal/core/outbound/manager/manager.go:403-431`（联动 `internal/core/outbound/direct/direct.go:210-217`）
- **触发条件**：
  - 管理员创建自定义 `direct` 出站并配置 `domain_strategy: "ipv6_only"`（或仅配置 IPv6 `send_through`），并由路由引用触发 60 秒周期健康检查。
- **后果**：
  - `checkOneHealth`（`manager.go:408`）固定探测 `core.Destination{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443}`。
  - `direct.Outbound.ResolveAddr`（`direct.go:215-217`）遇到 `ipv6_only` + IPv4 目标直接返回 `ErrIPv4Disabled`，导致 `checkOneHealth` 每次均上报 `OK: false, Error: "connect"`，面板持续误报健康出站离线。
- **建议修法**：
  - 在 `managedOutbound` 中记录出站的探测目标（当 `direct`/`wireguard` 为 `ipv6_only` 或 `send_through` 为纯 IPv6 时，探测 `[2606:4700:4700::1111]:443`；其余保持 `1.1.1.1:443`）。

---

### FA-G-04（中）：`ss2022` 未对 `env.Logger == nil` 兜底存在 panic 风险，`chacha20` TCP 协程缺少 `recover`

- **文件:行**：
  - `internal/core/proto/ss2022/ss2022.go:68-117, 460, 493, 522`
  - `internal/core/proto/ss2022/chacha20.go:175-216, 229, 253, 310`
- **触发条件**：
  - 调用 `ss2022.New(cfg, env)` 时 `env.Logger == nil`（与 `anytls.New`、`hysteria2.New`、`router.New` 默认回退 `slog.Default()` 的约定不一致），在发生任意 TCP 握手失败、UDP 读错/拒包或 chacha20 监听失败时触发。
  - 另外 `chacha20.go:175` 的 `userListener.handleTCPConn` 未像 `ss2022.go:411` 那样加 `defer recover()` + `safego.LogPanic`。
- **后果**：
  - 触发 nil pointer dereference panic；在 `udpLoop` 或 `chacha20.handleTCPConn` 中无 `recover` 会直接导致进程崩溃退出。
- **建议修法**：
  - 在 `ss2022.New` 入口统一执行 `if env.Logger == nil { env.Logger = slog.Default() }`；在 `chacha20.go:175` 补齐与 `ss2022.go:411` 一致的 `defer recover()` 保护。

---

### FA-G-05（中）：关键故障路径日志不足（缺关键定位字段或吞掉底层错误）

- **文件:行**：
  1. `internal/core/router/tcp.go:136-139`：`route tcp outbound missing (no fallback)`（Warn）仅打印 `outbound`、`dst`，缺少 `inbound`、`user_id`。
  2. `internal/core/router/udp.go:212`：`route udp outbound missing (no fallback)`（Warn）仅打印 `outbound`，缺少 `inbound`、`user_id`、`dst`。
  3. `internal/core/router/udp.go:555-560`：`resolveDestIP` 代理出站域名解析失败（`resolveUDPDomain` 返回 `rerr != nil`）时直接丢包返回，没有任何日志（对比直连分支 `udp.go:541` 记录了 `route udp resolve blocked/failed` 及 `inbound`/`user_id`/`outbound`/`dst`/`err`）。
  4. `internal/core/outbound/manager/manager.go:424-430, 490-493`：`checkOneHealth` 与 `Test` 将所有底层错误通过 `classifyOutboundErr` 折叠为 6 个宽泛标签（`timeout`/`dns`/`refused`/`auth`/`handshake`/`connect`）返回主控，但 Agent 本地完全不记录原始 `err`（如 TLS 证书不匹配、Reality short_id 错误、`ErrIPv4Disabled`、上游 HTTP 502 等），出问题时无法从 Agent 日志快速定位。
  5. `internal/core/hysteria2/hysteria2.go:376-393`：`userAuthenticator.Authenticate` 认证失败时未打 `Debug` 日志（对比 `anytls`、`ss2022` 均有认证失败 `Debug` 日志），排查客户端密码不匹配或被屏蔽时缺少观测点。
- **后果**：
  - 线上出现「出站缺失」「代理 UDP 不通」「出站健康检查报 `connect`/`handshake` 失败」「Hysteria2 鉴权失败」时，运维无法仅凭日志快速定位受影响的 `inbound`/`user_id` 或真实报错根因。
- **建议修法**：
  - 为上述 5 处补齐结构化字段（`inbound`、`user_id`、`outbound`、`dst`、`remote`、`err`），出站探测失败在 `Debug`（或限频 `Warn`）记录原始 `err`，且保持不输出凭据/密钥。

---

### FA-G-06（低）：`geodata.parseCIDRMsg` 未对 IPv4-mapped IPv6 CIDR 折算掩码位

- **文件:行**：`internal/core/router/geodata.go:336-345`
- **触发条件**：`geoip.dat` 中包含 16 字节 IPv4-mapped IPv6 CIDR（如 `::ffff:192.0.2.0/120`）。
- **后果**：第 340 行先调用 `addr = addr.Unmap()` 转为 32 位 IPv4，第 341 行检查 `int(bits) > addr.BitLen()`（`120 > 32`）直接返回 `false` 静默丢弃该前缀，与 `access_rules.go:103-109` 和 `matcher_primitives.go:52-58` 的处理不一致。
- **建议修法**：在 `Unmap()` 之前判断 `if addr.Is4In6()`，将 `bits` 折算为 `max(0, int(bits)-96)` 后再校验 `<= addr.BitLen()`。

---

### FA-G-07（低）：`anytls` 的 `enqueueFIN` 在通道满时静默丢弃 `CmdFIN`

- **文件:行**：`internal/core/proto/anytls/session.go:563-567`
- **触发条件**：单条 AnyTLS 会话在极短时间内并发关闭超过 256 条流（`finQueueSize = 256`），且此时 `finLoop` 阻塞在慢速对端写操作上。
- **后果**：`select` 落入 `default` 分支静默丢弃 `CmdFIN`，客户端侧对应流不会收到关闭通知，只能等待客户端自身超时回收。
- **建议修法**：至少在 `default` 分支输出限频 `Debug` 日志（含 `user_id`/`stream_id`），或在写锁释放后通过有界去重切片补发 `CmdFIN`。

---

### FA-G-08（低）：`router.ruleHits` 永不清理零增量条目；`SetTCPTimeout` 无并发保护

- **文件:行**：`internal/core/router/router.go:170-176, 494-502`
- **触发条件**：
  1. 长期运行期间多次删除/重建路由规则，`SnapshotRoutingStats()` 对 `outTraffic` 会删除空闲条目（`487-489`），但对 `ruleHits` 从不 `delete`，已删除的 `ruleID` 永久滞留在 map 中。
  2. `SetTCPTimeout` 直接写入普通字段 `r.tcpTimeout`，而 `relayTCP`（`tcp.go:413`）并发读取（当前仅启动期调用，无现网触发，但接口暴露为公共方法存在隐患）。
- **建议修法**：`SnapshotRoutingStats()` 中对 `cnt == 0` 的 `ruleHits` 执行 `delete(r.ruleHits, rid)`；将 `tcpTimeout` 改为 `atomic.Int64`（纳秒）。

---

### FA-G-09（低）：`direct.Outbound` DNS 缓存键未归一化大小写/尾点，且非法 `SendThrough` 静默忽略

- **文件:行**：`internal/core/outbound/direct/direct.go:139-143, 280-292, 392-401`
- **触发条件**：
  1. 不同客户端请求 `"Example.COM"`、`"example.com"`、`"example.com."`，在 `direct.lookupCached` 中被视为不同缓存键，重复发起 DNS 查询并占用多个缓存槽位。
  2. 管理员为自定义 `direct` 出站填写了格式错误的 `send_through`（如多空格或非法 IP），`net.ParseIP` / `netip.ParseAddr` 返回失败后静默退回默认出口，无报错也无日志。
- **建议修法**：`lookupCached` 构造 `dnsCacheKey` 前统一 `strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")`；在 `outbound/manager.buildOutbound` 解析 `DirectOutboundSettings` 时显式校验非空 `SendThrough` 为合法 IP，非法时返回错误。

---

### FA-G-10（低，延伸 DNS 范围）：`forward.DNSCache.UpdateOutbound` 缺少代次保护，在途查询可回填旧配置结果

- **文件:行**：`internal/agent/forward/dns.go:114-127, 226-326`
- **触发条件**：端口转发正处于 `runSingleflightLookup` 慢查询期间，管理端热更新了节点出站配置（切换 `DisableIPv6` 或 `DNS` 服务器），`UpdateOutbound` 执行 `clear(c.cache)` 后，旧的在途查询返回并写入 `c.cache[key]`。
- **后果**：旧 DNS 服务器的结果污染新配置缓存，最长持续 `defaultDNSTTL`（60 秒）。
- **建议修法**：仿照 `internal/core/outbound/direct/direct.go:144-153, 325` 引入 `configGen` / `cacheGen`，仅在代次一致时回填缓存。

---

## 三、已审无问题模块清单（覆盖面确认）

- `internal/core/core.go`、`internal/core/registry.go`、`internal/core/proto/all/all.go`：已审，无问题（公共契约、注册表读写锁保护清晰）。
- `internal/core/acceptbackoff/backoff.go`、`internal/core/fdpass/fdpass.go`：已审，无问题（退避可被 ctx 取消、日志限频 10s、FD 传递接口单向依赖）。
- `internal/core/router/sniffer.go`、`tcp_read_unix.go`、`tcp_read_other.go`、`limiter.go`、`matcher_primitives.go`：已审，无问题（R2-25 活跃直复用 + 静默即刻零缓冲归还、C-01/M29 分片令牌桶无饥饿、N14 严格域名规则优先于 server-first 端口启发式、IPv4-mapped IPv6 CIDR 统一 Unmap）。
- `internal/core/outbound/httpproxy/httpproxy.go`、`internal/core/outbound/socks5/socks5.go`、`internal/core/outbound/xout/*`：已审，无问题（CRLF 注入校验、握手期 `context.AfterFunc` 取消、SOCKS5 UDP 控制连接监控、`xout` WireGuard 密钥预校验与 `Close` 优雅排空均正确）。
- `internal/core/proto/anytls/anytls.go`、`frame.go`、`padding.go`、`uot.go`：已审，无问题（常量时间鉴权、M23 会话级接收缓冲上限防 OOM、分级帧池归还、UoT v2 缓冲复用）。
- `internal/core/proto/ss2022/multi_service.go`：已审，无问题（`atomic.Pointer` 无锁热替换用户表、`io.ReadFull` 完整读握手头、防重放与 ±30s 时间戳校验、UDP 会话 LRU 有界）。
- `internal/core/realitysrv/realitysrv.go`：已审，无问题（参数校验、默认 15s 握手超时与 `SessionTicketsDisabled`）。
- `internal/core/hysteria2/bridge.go`：已审，无问题（双 `net.Pipe` 半关闭、`hy2UDPPool` 满队列释放无泄漏、`activeRegistry` 并发安全）。
- `internal/core/ipblock/ipblock.go`、`auth_tracker.go`、`iplist.go`：已审，无问题（无锁快照查找、回环/主控/白名单保护、0600 原子落盘、有界 O(1) LRU、合并区间二分查找）。
- `internal/core/stats/stats.go`、`internal/core/tracker/tracker.go`、`ip_policy.go`：已审，无问题（零空载唤醒峰值采样、闲置回收防丢流量迁移、pending 占位连接隔离与有界 `killCloseTimeout`）。
- `internal/core/xray/inbound.go`、`config.go`、`conn.go`、`dispatcher.go`、`log.go`、`proxyproto.go`、`reuseport_linux.go`、`xhttp_enc.go`：已审，无问题（`StopAccepting` 仅移除入站监听保留存量排空、`UpdateUsers` 预构造防半状态、仅回环信任 PROXY protocol 且主动拒绝非回环伪造头、`Close` 归还残留 MultiBuffer、日志脱敏 UUID 与 password）。
- `internal/agent/snell/audit_dns.go`：已审，无问题（有界 LRU DNS 缓存、UDP 截断自动回退 TCP、启动前注入 hooks 无竞态）。
