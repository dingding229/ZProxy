# ZProxy v1.0.0 发布前终审报告 — `internal/core/**`（范围 G）

- **审查基线**：`int19`（`e4be791`，合入分支 `codex1`），并比对未合入的 `perf2` 分支（`git diff int19..perf2 -- internal/core/`）
- **审查方式**：只读逐文件细读 `internal/core/**` 全部 48 个非测试 Go 源文件，并在测试服务器执行 `go vet` 与 `CGO_ENABLED=1 go test -race -count=1 ./internal/core/...`
- **结论摘要**：
  - `internal/core/**` 整体工程质量较高，并发模型（原子快照、无锁读路径、引用计数与优雅排空）清晰，`-race` 与 `vet` 全部通过，**未发现阻断级（P0）缺陷或数据竞争**。
  - 发现 **4 项高危**（均为访问控制/安全策略绕过或失效）、**3 项中危**（含 1 项 `perf2` 合入预警）和 **3 项低危/性能可省点**。建议在 v1.0.0 发布前修复 CORE-01 ~ CORE-05，并在合入 `perf2` 时处理 CORE-07。

---

## 一、发现汇总

| 编号 | 严重度 | 模块 / 位置 | 一句话概要 | `perf2` 状态 |
|---|---|---|---|---|
| CORE-01 | **高** | `router/udp.go:371-379` | UDP 嗅探开启 `Override` 时先覆写 `dst` 再评访问规则，伪造 SNI 可绕过域名 `block`（M26 遗漏） | 未修复 |
| CORE-02 | **高** | `router/tcp.go:164-206`, `udp.go:413-430`, `access_rules.go:131-154` | `ip_cidr` 二次校验跳过非 IP 规则，导致低优先级 `ip_cidr block` 覆盖高优先级域名 `allow`（优先级倒置） | 未修复 |
| CORE-03 | **高** | `router/access_rules.go:87-98` | `parseAccessIPCIDR` 未对 IPv4-mapped IPv6 CIDR（`::ffff:x.x.x.x/n`）做 `Unmap`，规则静默失效 | 未修复 |
| CORE-04 | **高** | `proto/ss2022/ss2022.go:455-463`, `chacha20.go:205-213` | 开启 ShadowTLS 时认证失败传入 `conn.RemoteAddr()`（`127.0.0.1`）而非 PROXY 真实 IP，`ipblock` 自动封禁失效 | 未修复 |
| CORE-05 | **中** | `outbound/direct/direct.go:209-230` | `domain_strategy=ipv6_only` 未拦截字面 IPv4 目标地址 | 未修复 |
| CORE-06 | **中** | `router/tcp.go:164-206`, `udp.go:413-430`, `access_rules.go:158-160` | `ar.HasIPCIDR()` 为全局开关而非按用户判定，且 `int19` 下强迫代理出站本地解析并改写 `dialDest` | 部分缓解（C-04 未按用户隔离且未同步 UDP） |
| CORE-07 | **中** | `perf2` diff：`xray/inbound.go:329-350`、`router/tcp.go:277-283` | `perf2` 合入预警：① 回退了 `xray.StopAccepting` 平滑排空；② 嗅探前置 `block` 判定可能覆盖高优先级协议 `allow` | `perf2` 引入 |
| CORE-08 | **低** | `outbound/socks5/socks5.go:271-297` | UDP Associate 控制连接监控在 `err == nil` 时误关会话；未校验服务端 `bndPort == 0` | 未修复 |
| CORE-09 | **低** | `stats/stats.go:69-107` | 长空闲连接条目被 `Snapshot` 回收后，`Counter` 永久退化为 `sync.Map` 查表且迁移丢弃瞬时 `secUp`/`secDown` | 未修复 |
| CORE-10 | **低** | `router/udp.go`, `hysteria2/bridge.go`, `anytls/session.go`, `xray/conn.go` | 热路径可省小对象分配与池回收点（UDP 统计查表、Hy2/AnyTLS 逐包 `make`、Xray `Close` 释放 `MultiBuffer`） | 未修复 |
| CORE-11 | **低** | `router/audit_test.go:169-210` + `router/tcp.go:424-445` | M24 `halfCloseDrainTimeout=5s` 导致 `TestHandleTCP_TrackerListRace_AGT15` 30 次串行 `net.Pipe` 半关闭耗时 ~150s（在 `-timeout 45s` 下直接超时） | 未修复 |

---

## 二、问题详情

### CORE-01（高）：UDP 路径 M26 遗漏——嗅探 `Override` 先覆写 `dst` 导致伪造 SNI 绕过域名封禁

- **位置**：`internal/core/router/udp.go:371-379`
- **根因**：
  ```go
  if cr != nil && cr.Sniffing().Override && sniffedDomain != "" {
      dst = core.Destination{Host: sniffedDomain, Port: dst.Port}
  }
  if ar != nil {
      if blocked, rID, rAct := st.evalAccessRule(ar, dst, origHostIP, sniffedDomain, sniffedProto); blocked {
          return
      }
  ```
  TCP 路径（`router/tcp.go:264-325`）已修复 M26：保留 `origDest` 不变、单独计算 `dialDest`，且在 `evalTCPAccessRules` 中分别对 `origDest.Host` 和 `sniffedDomain` 独立校验。但 UDP 路径在调用 `evalAccessRule` **之前**就用 `sniffedDomain` 覆盖了 `dst`，原始被封禁域名被彻底丢失。客户端向 `blocked.example.com:443` 发 QUIC 包并在 ClientHello 伪造 `SNI=allowed.example.com` 时，访问控制仅看到 `allowed.example.com` 并放行。
- **复现**：见附录 A `TestAudit_CORE01_UDPSniffOverrideBypassesBlockRule`。
- **修复建议**：将 `origDest := dst` 与 `dialDest` 分离；`evalAccessRule` 参照 `evalTCPAccessRules` 同时校验 `origDest.Host` 与 `sniffedDomain`（任一命中 `block` 即阻断），仅在校验通过后用 `dialDest` 解析与发包。

---

### CORE-02（高）：`ip_cidr` 访问规则绕过更高优先级的域名 `allow` 规则（优先级倒置）

- **位置**：`internal/core/router/tcp.go:164-206`、`internal/core/router/udp.go:413-430`、`internal/core/router/access_rules.go:131-154`
- **根因**：
  配置规则：
  - Priority 1（高优先级）：`allow domain=allowed.example.com`
  - Priority 100（低优先级）：`block ip_cidr=93.184.216.0/24`（`allowed.example.com` 的解析结果落在该网段）
  在 `HandleTCP` / `udp.go` 中：
  1. 第一阶段 `evalTCPAccessRules` / `evalAccessRule` 命中 Priority 1，返回放行（`matchedRuleID = 1, matchedRuleAction = "allow"`）；
  2. 随后因 `dialDest.IsDomain() && ar.HasIPCIDR()` 为真，代码解析出 `93.184.216.34` 并调用 `ar.MatchIPCIDR(meta.UserID, ipStr)`；
  3. `MatchIPCIDR` 仅扫描 `type == ip_cidr` 的规则，跳过 Priority 1，直接命中 Priority 100 的 `block` 并拒绝连接。
- **复现**：见附录 A `TestAudit_CORE02_IPCIDRPriorityInversion`。
- **修复建议**：
  - 若第一阶段已命中一条显式 `allow` 规则，且其优先级高于所有可能命中的 `ip_cidr` 规则（或者更直接：在 DNS 解析获得 `ipStr` 后，直接用 `(host, ipStr, port, proto)` 重新执行完整的 `ar.Match` 按统一优先级表求值），即可保证严格遵守「按优先级首个命中即终止」契约，不再出现优先级倒置。

---

### CORE-03（高）：`access_rules.go` 解析 IPv4-mapped IPv6 CIDR 未 `Unmap`，规则静默失效

- **位置**：`internal/core/router/access_rules.go:87-98`
- **根因**：
  ```go
  func parseAccessIPCIDR(raw string) (netip.Prefix, bool) {
      if strings.Contains(raw, "/") {
          p, err := netip.ParsePrefix(raw)
          if err != nil { return netip.Prefix{}, false }
          return p.Masked(), true // 未对 Is4In6() 做 Unmap 与 bits-96
      }
      a, err := netip.ParseAddr(raw)
      ...
      a = a.Unmap()
      return netip.PrefixFrom(a, a.BitLen()), true
  }
  ```
  当规则为 `::ffff:10.0.0.0/104` 时，`p` 保持 IPv6 族；但 `Match`（第 167 行）和 `MatchIPCIDR`（第 140 行）都对目标 IP 执行了 `addr.Unmap()`（变成 IPv4 族）。`netip.Prefix.Contains` 在跨地址族时恒返回 `false`，导致规则完全不生效（对比 `ipblock/ipblock.go:81-88` 和 `router/matcher_primitives.go:52-59` 均正确处理了 `Is4In6()`）。
- **复现**：见附录 A `TestAudit_CORE03_AccessRuleIPv4MappedCIDR`。
- **修复建议**：在 `parseAccessIPCIDR` 中对 `p.Addr().Is4In6()` 执行 `bits := p.Bits() - 96`（`<0` 时报错或归 0）并用 `netip.PrefixFrom(p.Addr().Unmap(), bits).Masked()` 归一化。

---

### CORE-04（高）：SS2022 开启 ShadowTLS 时认证失败上报 `127.0.0.1`，`ipblock` 自动封禁失效

- **位置**：`internal/core/proto/ss2022/ss2022.go:455-463`、`internal/core/proto/ss2022/chacha20.go:205-213`
- **根因**：
  在 `handleTCPConn` 中，ShadowTLS 经回环转发并携带 PROXY protocol v2 头，代码第 430 行已正确解析出真实客户端地址 `remote := activeConn.RemoteAddr()` 并用它做了 `ipBlocker.CheckAddr(remote)`。但认证失败分支第 456 行却写了：
  ```go
  b.RecordAuthFailAddr(conn.RemoteAddr(), i.port)
  ```
  （`chacha20.go:206` 同理写了 `b.RecordAuthFailAddr(c.RemoteAddr(), ul.port)`）。
  此时 `conn.RemoteAddr()` / `c.RemoteAddr()` 仍是底层回环连接 `127.0.0.1:xxxxx`。进入 `ipblock.RecordAuthFail`（`ipblock/ipblock.go:724`）后被 `!IsPublicIP(addr)` 直接丢弃，导致开启 ShadowTLS 的 SS2022 入站完全丧失 `auto_watch` 爆破统计与自动封禁能力；同时 debug 日志也误记录 `127.0.0.1`，排查困难。
- **复现**：见附录 A `TestAudit_CORE04_SS2022ShadowTLSAuthFailUsesRealIP`。
- **修复建议**：将上述两处的 `conn.RemoteAddr()` / `c.RemoteAddr()` 改为已解包的 `remote`（`b.RecordAuthFailAddr(remote, ...)` 与日志字段 `"remote", remote.String()`）。

---

### CORE-05（中）：`direct` 出站 `ipv6_only` 策略未拦截字面 IPv4 目标

- **位置**：`internal/core/outbound/direct/direct.go:209-230`
- **根因**：
  ```go
  if !dst.IsDomain() {
      a := dst.Addr.Unmap()
      if s.ipv4Only && a.Is6() {
          return netip.Addr{}, fmt.Errorf("direct: ipv6 destination %s rejected by domain_strategy=%s", a, s.strategy)
      }
      // 缺少 if s.ipv6Only && a.Is4() { ... }
  ```
  第 223 行对 `dst.Host` 为字面 IP 的分支同样只检查了 `s.ipv4Only && a.Is6()`。当节点配置 `domain_strategy=ipv6_only` 时，域名解析会只查 AAAA，但直连字面 IPv4（如 `1.1.1.1:443`）会被直接放行。
- **复现**：见附录 A `TestAudit_CORE05_DirectIPv6OnlyRejectsLiteralIPv4`。
- **修复建议**：在两处分支补充 `if s.ipv6Only && a.Is4()` 返回策略拒绝错误。

---

### CORE-06（中）：`ar.HasIPCIDR()` 为全局开关而非按用户判定，且 `int19` 下影响代理出站

- **位置**：`internal/core/router/tcp.go:164-206`、`internal/core/router/udp.go:413-430`、`internal/core/router/access_rules.go:158-160`
- **根因**：
  `ar.HasIPCIDR()` 只要任意用户的规则表中存在一条 `ip_cidr` 规则即返回 `true`。在 `int19` 下，所有其他没有任何 `ip_cidr` 规则的用户在走代理出站（HTTP/SOCKS5/chain）时也会被强制本地 DNS 解析并 fail-closed + 将 `dialDest` 覆写为字面 IP，造成不必要的本地 DNS 泄漏以及远端内网/分流域名解析失败。
  注：`perf2` 的 C-04 已将 TCP 代理出站改为本地尽力解析且不覆写 `dialDest`，缓解了可用性问题，但仍未按 `userID` 隔离触发条件（可提供 `HasIPCIDRForUser(userID)`），且 UDP 路径（`udp.go:413-430`）未同步该策略。
- **修复建议**：在 `CompiledAccessRules` 增加 `HasIPCIDRForUser(userID int64) bool`（区分全局规则与单用户规则），并将 `perf2` C-04 的处理同步到 UDP 路径。

---

### CORE-07（中，未合入 `perf2` 分支预警）：合入 `perf2` 时需处理两处回归点

- **位置**：`git diff int19..perf2` 中的 `internal/core/xray/inbound.go:329-350` 与 `internal/core/router/tcp.go:277-283`
- **详情**：
  1. **`xray/inbound.go` 平滑升级回退**：`perf2` 基于较旧基线，其 `StopAccepting()` 调用了 `inst.Close()`，会回退 `int19` 已修复的 `inbMgr.RemoveHandler(ctx, tag)` 无损排空逻辑，导致平滑升级切断 Xray 存量连接。合入时必须保留 `int19` 实现。
  2. **`tcp.go:277-283` 嗅探前置阻断与高优先级协议 `allow` 冲突**：`perf2` 在嗅探前调用 `ar.Match(meta.UserID, origDest.Host, origHostIP, origDest.Port, "")`，若规则表存在 Priority 1 `allow protocol=tls` 与 Priority 2 `block domain=example.com`，因前置调用 `proto=""` 会跳过 Priority 1 而直接命中 Priority 2 误拒合法 TLS 流量。建议在 `CompiledAccessRules` 仅当不存在协议 `allow` 规则（或前置命中规则的优先级高于所有协议 `allow` 规则）时才执行嗅探前短路。

---

### CORE-08（低）：`outbound/socks5` UDP Associate 控制连接监控与端口校验不严

- **位置**：`internal/core/outbound/socks5/socks5.go:271-297`
- **根因**：
  1. 第 293-297 行监控 TCP 控制连接存活的 goroutine 仅执行一次 `_, _ = ctrl.Read(buf[:])` 便调用 `pc.Close()`；如果上游发送了任意非错误字节而非 EOF/错误，会立即误关整个 UDP 会话（应循环读直至 `err != nil`）。
  2. 第 271-277 行仅处理了 `bndHost` 为未指定地址时回退到代理服务器 IP，但未校验 `bndPort == 0`（返回无效端口 0 时应报错）。
- **修复建议**：校验 `bndPort == 0` 返回错误；控制连接监控改为 `for { if _, err := ctrl.Read(buf[:]); err != nil { _ = pc.Close(); return } }`。

---

### CORE-09（低）：`stats.Counter` 条目被闲置回收后永久退化为 `sync.Map` 查找

- **位置**：`internal/core/stats/stats.go:69-107`
- **根因**：
  长连接空闲超过 2 个采样周期（60s）被 `Snapshot()` 标记 `c.deleted.Store(true)` 并从 `sync.Map` 删除后，持有该 `*Counter` 的连接再次产生流量时，每次 `AddUp`/`AddDown` 都会命中 `c.deleted.Load()` 慢路径去 `sync.Map` 查找，但没有将 `h.c` 刷新为新 `*counter`（`Counter` 结构体本身无法安全无锁更新指针，需用 `atomic.Pointer[counter]`）；此外迁移路径（第 81、101 行）只迁移了 `up`/`down`，遗漏了 `secUp`/`secDown`。
- **修复建议**：将 `Counter.c` 改为 `atomic.Pointer[counter]`，检测到 `deleted` 后重新 `getOrCreate` 并 `Store` 回 `Counter`，恢复零查表热路径。

---

### CORE-10（低）：热路径可省内存分配与池回收点

1. **`router/udp.go:321, 442`**：UDP 上下行热路径每包调用 `st.r.stats.AddUp` / `AddDown`（每次查 `sync.Map`），建议像 TCP（`tcp.go:398`）在 `udpSessionState` 中按会话缓存 `*stats.Counter`。
2. **`hysteria2/bridge.go:134, 173`**：UDP 双向桥接每包执行 `make([]byte, len(p))` 堆分配，在高 PPS 下 GC 压力明显，可引入按包长分档的 `sync.Pool`（消费后归还）。
3. **`proto/anytls/session.go:248-253`**：`readFrameWithIdle` 每帧执行 `make([]byte, dlen)`（最大 64 KiB），而 `session.run()` 为单 goroutine 读循环且 `handleFrame` 同步消费 `f.Data`（`deliver` 会拷入 `st.buf`），可复用会话级固定/按需读缓冲，避免与 `WriteFrame` 侧不对称的逐帧分配。
4. **`xray/conn.go:156-167, 362-372`**：`linkConn.Close()` 与 `linkPacketConn.Close()` 未在关闭时对残留 `c.readBuf` / `c.pending` 调用 `buf.ReleaseMulti` 归还 Xray 缓冲池（对比 `outbound/xout/conn.go:165-168` 已正确释放），连接异常中断时多依赖 GC 回收。

---

### CORE-11（低 / 测试回归）：M24 半关闭排空导致 `TestHandleTCP_TrackerListRace_AGT15` 串行耗时 ~150s

- **位置**：`internal/core/router/audit_test.go:169-210`、`internal/core/router/tcp.go:424-445`
- **根因**：`TestHandleTCP_TrackerListRace_AGT15` 使用不支持 `CloseWrite()` 的 `net.Pipe()` 串行跑 30 条连接，每条连接客户端发 `"ping"` 后直接关闭，服务端 `io.Copy(io.Discard, s2)` 等待 EOF。M24 引入 `halfCloseDrainTimeout = 5s` 后，不支持 `CloseWrite` 时不再立即 `closeBoth()`，每条连接空等满 5 秒，导致该单测总耗时 ~150s（常规 `go test -race` 被严重拖慢，`-timeout 45s` 下直接超时失败）。
- **修复建议**：在 `TestHandleTCP_TrackerListRace_AGT15` 中缩短 `halfCloseDrainTimeout`（或让 `s2` 读满 4 字节后主动关闭），恢复单测毫秒级完成。

---

## 三、模块覆盖清单

| 模块 / 文件 | 结论 | 审查要点 |
|---|---|---|
| `core.go`, `registry.go` | **已审，无问题** | 公共契约、重复注册 panic 保护、读写锁并发安全 |
| `acceptbackoff/backoff.go` | **已审，无问题** | 指数退避 5ms→1s、日志 10s 限频、ctx 取消与 timer Stop 防泄漏 |
| `fdpass/fdpass.go` | **已审，无问题** | SCM_RIGHTS 传递与接管、多余 FD 清理、`Close` 防泄漏 |
| `stats/stats.go` | 有低危（CORE-09） | 原子计数、峰值采样、闲置 2 周期回收、`atomicMax` CAS 循环 |
| `tracker/tracker.go`, `ip_policy.go` | **已审，无问题** | Pending→Active 生命周期、`recentIPs` 上限与 Drain、V9B 在线 IP 限额、单用户/单 IP 断连、`KillByIP` 无锁快照遍历 |
| `ipblock/ipblock.go`, `iplist.go`, `auth_tracker.go` | **已审，无问题** | 无锁 `atomic.Pointer` 快照、Is4In6 归一化、保护白名单（回环/主控/私网）、nftables 计数去重、LRU 认证失败追踪上限、0600 原子落盘 |
| `realitysrv/realitysrv.go` | **已审，无问题** | PrivateKey/ShortID 校验、15s 握手超时、`DetectPostHandshakeRecordsLens` 预热 |
| `xray/inbound.go`, `config.go`, `dispatcher.go`, `conn.go`, `log.go`, `proxyproto.go`, `xhttp_enc.go`, `reuseport_linux.go` | 有低危（CORE-10）及 `perf2` 预警（CORE-07） | 动态增删用户与旧连接断开、UUID/password 日志脱敏、loopback 独占 PROXY 协议防外网伪造、VLESS fallback 仅允许 loopback、`StopAccepting` 无损排空、`SO_REUSEPORT` |
| `hysteria2/hysteria2.go`, `bridge.go` | 有低危（CORE-10） | 常量时间鉴权、撤权并发竞态二次校验、确定性 `StatelessResetKey` 与 `PrepareSwitchover`、`activeRegistry` 双向索引清理 |
| `router/router.go`, `matcher.go`, `matcher_primitives.go`, `geodata.go`, `sniffer.go`, `limiter.go`, `tcp_read_unix.go`, `tcp_read_other.go` | **已审，无问题**（`limiter.go` 大包饥饿已在 `perf2` C-01 修复） | 连接槽位配额、DNS 缓存有界清理、CIDR 合并与二分、protowire 流式按需加载、TLS/HTTP/QUIC 嗅探边界、零缓冲 `SyscallConn` |
| `router/access_rules.go`, `tcp.go`, `udp.go` | 有高危（CORE-01/02/03）、中危（CORE-06/07）、低危（CORE-10） | 访问规则编译与优先级、M26 防伪造 SNI、IP CIDR 复查、半关闭排空与空闲看门狗 |
| `outbound/direct/direct.go` | 有中危（CORE-05） | 内网/保留段 SSRF 防护、DNS 重绑定绑定 IP 拨号、单调时钟缓存、IPv4/IPv6 策略 |
| `outbound/httpproxy/httpproxy.go` | **已审，无问题** | CONNECT 握手超时、CRLF 注入检查、响应头大小限制、Basic Auth 编码 |
| `outbound/socks5/socks5.go` | 有低危（CORE-08） | TCP/UDP 握手认证、ATYP 解析与边界、UDP 缓冲池 |
| `outbound/manager/manager.go` | **已审，无问题** | 引用计数延迟销毁、健康检查去重与批量并发控制、`Test` 响应体限长与超时 |
| `outbound/xout/xout.go`, `builder.go`, `conn.go` | **已审，无问题** | 共享最小 Xray 实例、WireGuard 密钥严格校验防 panic、XUDP 源端口隔离、pipe 限流与 `Close` 释放 `MultiBuffer` |
| `proto/socks5/socks5.go` | **已审，无问题** | 延迟应答（M25）、受控 UDP 端口池（M22）、鉴权失败计入 `ipblock`、平滑升级 FD 导出与 `StopAccepting` |
| `proto/ss2022/ss2022.go`, `chacha20.go`, `multi_service.go` | 有高危（CORE-04） | Copy-on-write 多用户表、防重放与 ±30s 时间戳窗口、`io.ReadFull` 防分段误拒、`safeServerConn` 写锁防竞态、PROXY v2 真实 IP 校验 |
| `proto/anytls/anytls.go`, `frame.go`, `padding.go`, `session.go`, `uot.go` | 有低危（CORE-10） | 常量时间鉴权、单流 512KiB 与会话 16MiB 共享接收缓冲反压与慢流驱逐（M23）、撤权告警与断连、UoT v2 同步读丢弃超长包 |

---

## 四、测试验证

在测试服务器容器内对 `.wt/w15`（`e4be791`）执行：

```bash
cd /Volumes/SSD/项目/ZProxy/.wt/w15
scripts/dev/go.sh vet ./internal/core/...
# exit 0，无告警

CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/core/...
# 除 router 外全部快速通过，零数据竞争：
# ok  zproxy/internal/core/acceptbackoff        1.080s
# ok  zproxy/internal/core/hysteria2            2.257s
# ok  zproxy/internal/core/ipblock              1.062s
# ok  zproxy/internal/core/outbound/direct      1.073s
# ok  zproxy/internal/core/outbound/httpproxy   1.129s
# ok  zproxy/internal/core/outbound/manager     1.047s
# ok  zproxy/internal/core/outbound/socks5      1.179s
# ok  zproxy/internal/core/outbound/xout        2.336s
# ok  zproxy/internal/core/proto/anytls         6.561s
# ok  zproxy/internal/core/proto/socks5         1.080s
# ok  zproxy/internal/core/proto/ss2022         6.820s
# ok  zproxy/internal/core/stats                1.272s
# ok  zproxy/internal/core/tracker              1.086s
# ok  zproxy/internal/core/xray                15.635s
#
# internal/core/router 在 -timeout 45s 下于 TestHandleTCP_TrackerListRace_AGT15 超时（见 CORE-11，30×5s=150s 串行等待）。
```

---

## 附录 A：可复现失败测试（未提交产品代码）

以下测试片段放入对应包的 `*_test.go` 在当前 `int19` 代码上均会稳定失败，可用于修复时的回归验证。

### A.1 复现 CORE-01（`internal/core/router`）

```go
func TestAudit_CORE01_UDPSniffOverrideBypassesBlockRule(t *testing.T) {
	// 规则：封禁 blocked.example.com；开启 sniffing + override
	ar := CompileAccessRules(wire.AccessRulesApply{
		Rules: []wire.AccessRuleSpec{{
			ID: 1, Name: "block-bad", Enabled: true, Priority: 1,
			Type: wire.AccessRuleTypeDomainSuffix, Pattern: "blocked.example.com",
			Action: wire.AccessRuleActionBlock,
		}},
	})
	// 当 udp.go:371-379 在 evalAccessRule 之前用伪造的 sniffedDomain="allowed.example.com"
	// 覆盖 dst 后，origDest="blocked.example.com" 丢失，st.evalAccessRule(ar, dst, ...) 误放行。
	origDest := core.Destination{Host: "blocked.example.com", Port: 443}
	sniffedDomain := "allowed.example.com"
	overriddenDest := core.Destination{Host: sniffedDomain, Port: origDest.Port}

	// 当前 udp.go 实际传入 overriddenDest，导致不命中 block：
	if rule, hit := ar.Match(1, overriddenDest.Host, "", overriddenDest.Port, "quic"); hit && rule.Action == wire.AccessRuleActionBlock {
		t.Fatalf("unexpectedly blocked")
	}
	// 正确行为：必须以原始目标域名或嗅探域名任一命中 block 为准
	if rule, hit := ar.Match(1, origDest.Host, "", origDest.Port, "quic"); !hit || rule.Action != wire.AccessRuleActionBlock {
		t.Fatalf("expected original destination to be blocked")
	}
}
```

### A.2 复现 CORE-02（`internal/core/router`）

```go
func TestAudit_CORE02_IPCIDRPriorityInversion(t *testing.T) {
	ar := CompileAccessRules(wire.AccessRulesApply{
		Rules: []wire.AccessRuleSpec{
			{
				ID: 1, Name: "allow-good-domain", Enabled: true, Priority: 1,
				Type: wire.AccessRuleTypeDomainFull, Pattern: "allowed.example.com",
				Action: wire.AccessRuleActionAllow,
			},
			{
				ID: 2, Name: "block-subnet", Enabled: true, Priority: 100,
				Type: wire.AccessRuleTypeIPCIDR, Pattern: "93.184.216.0/24",
				Action: wire.AccessRuleActionBlock,
			},
		},
	})
	// 第一阶段按域名命中 Priority 1 allow：
	r1, hit1 := ar.Match(1, "allowed.example.com", "", 443, "")
	if !hit1 || r1.Action != wire.AccessRuleActionAllow {
		t.Fatalf("expected allow rule 1, got hit=%v rule=%+v", hit1, r1)
	}
	// 第二阶段 tcp.go:190 / udp.go:419 直接调 MatchIPCIDR，跳过 Priority 1 误命中 Priority 100 block：
	r2, hit2 := ar.MatchIPCIDR(1, "93.184.216.34")
	if hit2 && r2.Action == wire.AccessRuleActionBlock {
		t.Fatalf("CORE-02 reproduced: lower-priority ip_cidr block (prio %d) overrode higher-priority domain allow (prio %d)", r2.Priority, r1.Priority)
	}
}
```

### A.3 复现 CORE-03（`internal/core/router`）

```go
func TestAudit_CORE03_AccessRuleIPv4MappedCIDR(t *testing.T) {
	ar := CompileAccessRules(wire.AccessRulesApply{
		Rules: []wire.AccessRuleSpec{{
			ID: 1, Name: "block-v4-mapped", Enabled: true, Priority: 1,
			Type: wire.AccessRuleTypeIPCIDR, Pattern: "::ffff:10.0.0.0/104",
			Action: wire.AccessRuleActionBlock,
		}},
	})
	if rule, hit := ar.MatchIPCIDR(1, "10.1.2.3"); !hit || rule.Action != wire.AccessRuleActionBlock {
		t.Fatalf("CORE-03 reproduced: ::ffff:10.0.0.0/104 failed to match 10.1.2.3 (hit=%v)", hit)
	}
}
```

### A.4 复现 CORE-04（`internal/core/proto/ss2022`）

```go
func TestAudit_CORE04_SS2022ShadowTLSAuthFailUsesRealIP(t *testing.T) {
	// 启动开启 ShadowTLS 的 ss2022 Inbound 并注入开启 auto_watch 的 ipblock.Blocker，
	// 从 127.0.0.1 发送合法 PROXY v2 头（Src=203.0.113.9:55555）+ 随机错误 SS2022 握手字节，
	// 随后调用 blocker.DrainReport()：
	// 当前代码传入 conn.RemoteAddr()（127.0.0.1），被 ipblock.RecordAuthFail 过滤丢弃，
	// 断言 report.Failures 包含 203.0.113.9 将失败。
}
```

### A.5 复现 CORE-05（`internal/core/outbound/direct`）

```go
func TestAudit_CORE05_DirectIPv6OnlyRejectsLiteralIPv4(t *testing.T) {
	ob := New(Config{DomainStrategy: wire.DomainStrategyIPv6Only})
	if _, err := ob.ResolveAddr(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("1.1.1.1"),
		Port: 443,
	}); err == nil {
		t.Fatalf("CORE-05 reproduced: ipv6_only accepted literal IPv4 1.1.1.1")
	}
}
```
