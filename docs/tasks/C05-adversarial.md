# C-05 SOCKS5 单端口 UDP 复用对抗性验证报告

- **验证基线**：`perf2` 分支 commit `3f7aca8`（`fix(socks5): UDP 中继改为每入站单端口按源端点复用（C-05）`）
- **验证方式**：只读代码审查 + 测试服务器隔离容器 `zproxy-c05-adv`（`golang:1.26-bookworm`）中针对真实 `socks5.Inbound` + `router.Router` + `stats.Stats` + `tracker.Tracker` 实测（未修改任何产品代码）
- **总体结论**：
  - **10k pps 小包压测与并发能力表现优秀**：9.45k pps 双向 64B 小包 0% 丢包，整进程（含客户端/Echo/Agent）CPU 仅 `45.5%`，`HeapInuse 6.34 MB`、`VmRSS 16.49 MB`、零协程泄漏。
  - **发现 2 项高危（P1）语义/安全问题、2 项中危（P2）抗攻击/健壮性问题、1 项低危（P3）优化项**：核心风险集中在「同 NAT 公网 IP 多客户端/迟到包抢占 `pending` 队列」与「伪造源地址灌包在查表前先解码导致堆分配和合法会话丢包」。

---

## 一、问题清单（按严重度排序）

| 编号 | 严重度 | 类别 | 代码位置 | 核心后果 |
|---|---|---|---|---|
| **ADV-01** | **P1（高）** | 同 NAT 多客户端 | `internal/core/proto/socks5/socks5.go:621,698-739` | 同公网 IP 下并发 `UDP ASSOCIATE` 发生**跨用户会话劫持、访问规则绕过与流量错记**；同 IP 未认证进程可劫持空闲 `pending` 关联 |
| **ADV-02** | **P1（高）** | 迟到数据报 | `internal/core/proto/socks5/socks5.go:625-633,698-739` | 旧关联关闭后的在途迟到包在同 IP 新建关联时**劫持新会话**，导致新客户端真实 socket 永久黑洞 |
| **ADV-03** | **P2（中）** | NAT 重绑定 | `internal/core/proto/socks5/socks5.go:697-739` | 客户端 UDP 源端口变化后原关联 **100% 静默黑洞**；若同 IP 有新关联在 `pending`，重绑定后的包会劫持新关联 |
| **ADV-04** | **P2（中）** | 伪造源灌包 | `internal/core/proto/socks5/socks5.go:690,696,911-945` | 未关联的伪造包先执行 `decodeUDPPacket` 再查表，畸形包（`errors.New`）与域名包（`ATYP=0x03`）触发**每包 1 次堆分配**，187k pps 下导致合法会话 **10% 丢包** |
| **ADV-05** | **P3（低）** | 10k pps 热路径 | `internal/core/proto/socks5/socks5.go:742,825,958-975` | 10k pps 下 CPU/内存已很低，但上下行每包仍各分配 1 次 payload/编码切片，高 PPS（50k+）场景可进一步零分配化 |

---

## 二、逐项复现、实测数据与修复建议

### ADV-01（P1）：同 NAT 公网 IP 多客户端跨用户劫持、策略绕过与流量错记

- **文件与行号**：
  - `internal/core/proto/socks5/socks5.go:621`（`register` 仅按 `clientIP` 追加到 `h.pending[ip]`）
  - `internal/core/proto/socks5/socks5.go:698-739`（`readLoop` 在 `pinned[srcAP]` 未命中时直接从 `h.pending[srcAP.Addr()]` 按 FIFO 认领）
- **实测复现**：
  1. **跨用户策略绕过 + 流量错记（场景 1a/1b）**：同 IP（`127.0.0.1`）下配置访问规则禁止 `User 1` 访问回显端口、`User 2` 允许。`User 1` 先发起 `UDP ASSOCIATE (0.0.0.0:0)`、`User 2` 后发起；`User 2` 先发 500B UDP 包，`User 1` 后发 500B UDP 包。
     - 实测结果：
       - `User 2`（本应放行）认领了 `pending[0]`（`User 1` 关联），被 `User 1` 规则拦截：`i/o timeout`；
       - `User 1`（本应被阻断）认领了 `pending[1]`（`User 2` 关联），**成功绕过访问规则**收到 510B 回显（`err=<nil>`），且流量全部错记至 `UserID=2`（`up=500 down=500`）。
  2. **同 NAT 未认证进程劫持待锁定关联（场景 1c）**：`User 1` 发起 `UDP ASSOCIATE (0.0.0.0:0)` 后尚未发 UDP 包，同 IP 另一未认证进程向中继端口发送合法 SOCKS5 UDP 包。
     - 实测结果：未认证进程直接劫持 `User 1` 关联并收到回显（`n=22, err=<nil>`），流量计入 `UserID=1`（`Up:12 Down:12`）；`User 1` 真实 socket 随后发包全部超时黑洞。
- **建议**：
  1. **单端口内止血**：
     - 给 `pending` 关联加认领超时（如 10s，未收到首包则摘除 `pending`），大幅缩短劫持窗口；
     - 限制单 `clientIP` 最大 `pending` 队列长度（如 64），防止单 IP 堆叠造成线性扫描与内存占用；
  2. **跨用户隔离决策**：RFC 1928 UDP 数据报本身不含用户凭据/会话令牌，单端口下无法从包头区分同 NAT IP 的多个用户（主流客户端均发 `0.0.0.0:0`）。建议：
     - 若需保留严格多用户隔离：检测到同 `clientIP` 已有**不同 `UserID`** 处于 `pending` 时记录警告，或在文档明确声明「SOCKS5 UDP 单端口复用不适合多用户共用同一出口 NAT IP 的强隔离场景，该场景应使用 SS2022/AnyTLS/VLESS 等带用户鉴权的协议」。

---

### ADV-02（P1）：关联结束后迟到数据报劫持同 IP 新建关联

- **文件与行号**：
  - `internal/core/proto/socks5/socks5.go:625-633`（`unregister` 立即 `delete(h.pinned, sess.clientAP)`）
  - `internal/core/proto/socks5/socks5.go:698-739`（已删除端口的迟到包落入 `pending` 认领路径）
- **实测复现**：
  1. **单独关闭（场景 3a）**：`User 1` 关闭 TCP 控制连接 30ms 后，旧端口 `P1` 迟到包被干净丢弃（`i/o timeout`），无 panic/泄漏。
  2. **关闭后同 IP 紧接着新建关联（场景 3b）**：`User 1` 关闭 TCP 后，同 IP 的 `User 2` 发起新 `UDP ASSOCIATE` 进入 `pending`；`User 1` 旧端口 `P1` 的迟到包先于 `User 2` 首包到达。
     - 实测结果：`User 1` 迟到包成功认领并锁定 `User 2` 的新关联（`u1` 收到 `n=28, err=<nil>`），`User 2` 真实 UDP socket 随后发包被 **100% 静默黑洞**（`i/o timeout`）。
- **建议**：
  - 在 `udpRelayHub` 增加近期关闭端点冷却表 `recentlyClosed map[netip.AddrPort]int64`（单调时间戳，TTL 3–5 秒，设容量上限如 4096 并惰性淘汰）。
  - `unregister` 移除已锁定 `clientAP` 时记入冷却表；`readLoop` 在 `pinned` 未命中且 `srcAP` 仍在冷却期内时，**禁止认领 `hintPort == 0` 的 `pending` 关联**，直接丢弃（仅当新关联显式声明 `hintPort == srcAP.Port()` 时才放行）。

---

### ADV-03（P2）：客户端源端口变化（NAT 重绑定）导致黑洞与潜在串流

- **文件与行号**：
  - `internal/core/proto/socks5/socks5.go:697-739`（锁定后 `pinned[srcAP]` 不可变更）
- **实测复现**：
  1. **单会话 NAT 重绑定（场景 2a）**：`User 1` 锁定 `P1` 正常回显后，保持 TCP 控制连接不断，将 UDP 源端口切换为 `P2` 连续发送 5 包。
     - 实测结果：`0/5` 收到回复（100% 静默黑洞），直到客户端超时重建 `UDP ASSOCIATE`。
  2. **重绑定叠加同 IP 新关联（场景 2b）**：`User 1` 仍在线（锁定 `P1`）时，同 IP `User 2` 发起新 `UDP ASSOCIATE`，`User 1` 重绑定后的 `P2` 发包先到达。
     - 实测结果：`P2` 劫持了 `User 2` 的新关联（`n=31, err=<nil>`），`User 2` 真实 socket 黑洞。
- **建议**：
  - 这是「M23 防同 IP 端口劫持」与「移动网络 NAT 重绑定容忍」之间的固有权衡：
    - 默认保持严格锁定，在 `DESIGN.md` 明确说明 NAT 重绑定需由客户端重建 `UDP ASSOCIATE`；
    - 如需兼顾单用户 4G/5G 重绑定，可仅在「该 `clientIP` 仅存 1 个 `pinned` 会话、无 `pending` 会话、且原端点已空闲 `>= 10s`」的严格条件下允许重绑定。

---

### ADV-04（P2）：伪造源地址灌包先解码后查表，引发每包堆分配与合法会话丢包

- **文件与行号**：
  - `internal/core/proto/socks5/socks5.go:690`（`decodeUDPPacket` 在 `pinned`/`pending` 查找之前执行）
  - `internal/core/proto/socks5/socks5.go:696`（每包对未关联源加 `sync.Mutex` 排他锁）
  - `internal/core/proto/socks5/socks5.go:911,915,923,930,935,940,945`（错误路径每次 `errors.New(...)` 堆分配）
  - `internal/core/proto/socks5/socks5.go:942`（`ATYP=0x03` 执行 `dst.Host = string(pkt[off:off+dlen])` 堆分配）
- **实测数据（2s 发送 100,000 伪造包，同时 5 个合法关联共 100 pps 探测）**：

| 灌包类型 | 灌包速率 | 进程 CPU | `TotalAlloc` | `Mallocs`（每包） | GC 次数 | 合法会话到达率 |
|---|---:|---:|---:|---:|---:|---:|
| `malformed`（畸形头） | 163,304 pps | 108.8% | 1,688.1 KB | 99,228（**0.99/pkt**） | 0 | **56/60（-6.7% 丢包）** |
| `spoof-ipv4`（合法 IPv4 头） | 192,417 pps | 115.6% | 15.8 KB | 569（0.01/pkt） | 0 | 50/50（0% 丢包） |
| `spoof-domain`（合法 64B 域名头） | 187,104 pps | 123.3% | **5,880.8 KB** | 94,297（**0.94/pkt**） | **1** | **45/50（-10.0% 丢包）** |

- **建议**：
  1. **先只读查表再解码**：将 `hub.mu` 改为 `sync.RWMutex`；`readLoop` 先以 `RLock` 检查 `sess := h.pinned[srcAP]` 与 `hasPending := len(h.pending[srcAP.Addr()]) > 0`。若 `sess == nil && !hasPending`，**直接零分配、零解码丢弃**（无需调用 `decodeUDPPacket`）；命中 `sess` 或 `hasPending` 时再调用 `decodeUDPPacket`（仍严格满足 M23「先完整校验解码再锁定 `pending`」）。
  2. **消除错误路径堆分配**：将 `decodeUDPPacket` 中 7 处 `errors.New(...)` 提升为包级哨兵错误变量（`var errShortUDPPacket = errors.New(...)`）。
  3. **接入 `ipBlocker`（可选）**：`readLoop` 对未命中 `pinned` 的包或所有包先查 `i.ipBlocker`（注意热路径仅做快速无锁检查），保证动态封禁后 UDP 同步生效。

---

### ADV-05（P3）：10k pps 小包压测基线与热路径小分配优化

- **文件与行号**：
  - `internal/core/proto/socks5/socks5.go:742-743`（上行每包 `make([]byte, len(payload))`）
  - `internal/core/proto/socks5/socks5.go:825,958-975`（下行 `encodeUDPPacket` 每包 `make([]byte, ...)`）
- **实测数据（20 并发会话 × 500 pps，64B 载荷，持续 8s，双向共 ~18.9k datagrams/s）**：
  - 发送 / 接收：`77,478 / 77,478`（实测 `9,447 pps` 上行 + `9,447 pps` 下行，**丢包率 `0.00%`**）
  - CPU：整进程（含 20 客户端 + Echo + SOCKS5 + Router）总 CPU **`45.5%`**
  - 内存：**`HeapInuse = 6.34 MB`**、`HeapAlloc = 5.54 MB`、`VmRSS = 16.49 MB`
  - 分配与 GC：`TotalAllocRate = 3.65 MB/s`、`Mallocs/pkt = 11.01`（含测试端）、`NumGC = 10`、8s 总 GC 停顿 `5.01 ms`、结束后 Goroutines 回落至 `2`
  - **CPU pprof Top 热点（8.21s，总采样 3.63s）**：
    1. `internal/runtime/syscall/linux.Syscall6`：`57.85%`（内核 UDP 收发系统调用为主，无用户态锁争用）
    2. `runtime.selectgo`：`4.13% cum`
    3. `runtime.netpoll`：`5.23% cum`
    4. `runtime.futex`：`2.75%`
- **建议**：
  - 10k pps 级别当前表现已很稳健，不阻塞发布；
  - 若后续面向 50k+ pps 单入站 UDP，`WritePacket` 对 `len(payload) <= 1800` 可改用栈上 `[2048]byte` 编码缓冲，`muxUDPPacket.data` 可改用小包 `sync.Pool` 进一步压低 GC 频率。
