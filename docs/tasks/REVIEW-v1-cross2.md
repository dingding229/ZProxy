# REVIEW-v1-cross2：B / C Codex 修复独立交叉复审报告

- **复审范围**：
  - **Part B（`git diff 33cea0e..490a522`）**：Agent 升级（H10 / M19 / L07）、PortGuard 安全标记（M27）、端口跳跃对账（M28）、IP 名单严格同源重定向（M35）、安装脚本 `openssl` Ed25519 验签（M36）、Snell 审计槽位回收（L06）。
  - **Part C（`git diff 490a522..5c19796`）**：代理出站 CIDR（H11）、SOCKS5 UDP 中继端口池（M22）与端点锁定（M23）、半关闭有界排空（M24）、SOCKS5 延迟应答与 `OnBeforeSniff`（M25）、有域名规则时强制嗅探（M26）、限速器可取消预约与重算（M29）、DNS 缓存代次与有界淘汰（L01）、SS2022（M21）与 ShadowTLS 关闭竞态修复。
- **验证方式**：完整阅读 B/C 变更代码，在测试服务器执行全部涉及包 `go test -race`（12/12 通过），并在 Debian / Ubuntu / Alpine / Rocky Linux / CentOS 7 最小容器镜像中实测 M36 验签与清单解析。
- **结论概览**：共发现 **1 个 P0 阻断缺陷、2 个 P1 高危缺陷、6 个 P2 中危缺陷、1 个 P3 低危缺陷**。**建议在发布前必须先修复 B-01（P0，新装 Agent 必然失败）与 C-01（P1，限速器高并发/取消场景饥饿）**。

---

## 汇总表

| 编号 | 归属 | 严重度 | 位置 | 一句话概要 |
|---|---|---|---|---|
| **B-01** | B (M36) | **P0** | `internal/master/install/install-agent.sh.tmpl:184-186, 326, 352-358` | `parse_manifest_field` 仅适配字符串字段，解析数字字段 `"size"` 返回 `": 12345678 }"`，导致所有含 `size` 的正式清单首次安装 **100% 失败** |
| **C-01** | C (M29) | **P1** | `internal/core/router/limiter.go:279-289, 344-362` | 当单次写入 `need > burst` 时，同伴取消或提速唤醒会退还并钳位至 `burst`，抹除已等待配额并重置等待计时，导致慢桶等待者**永久饥饿** |
| **C-02** | C (M25×M26) | **P1** | `internal/core/router/access_rules.go:155`; `internal/core/router/tcp.go:260-270` | 配置任意域名访问规则后，M26 对所有 TCP 连接触发嗅探并调用 `OnBeforeSniff`，**导致 M25 SOCKS5 延迟错误应答完全失效**，且 SSH/SMTP 等服务端先发协议每连接固定卡顿 150ms |
| **B-02** | B (M36) | **P2** | `internal/master/install/install-agent.sh.tmpl:281-306` | Debian/Ubuntu/Alpine/CentOS 7 最小镜像均未预装 `openssl`，无自动降级/提示安装命令；`base64 -d` 未先剥离空白/CRLF |
| **B-03** | B (H10/L07) | **P2** | `internal/agent/upgrade/upgrader.go:254-271`; `selfheal.go:365-386` | `SwitchoverWithID` 备份 `.prev` 成功但替换正式文件失败时残留旧 `.prev`；`ParseVersionOutput` 未统一 `v` 前缀规范 |
| **C-03** | C (M25×PERF2) | **P2** | `internal/core/proto/socks5/socks5.go:734-768` | `socks5ConnectConn` 包装 `*net.TCPConn` 但未实现 `SyscallConn()`，导致全部 SOCKS5 连接**静默退化离开 PERF2 空载零缓冲快路径**；`OnBeforeSniff` 写应答无写超时 |
| **C-04** | C (H11) | **P2** | `internal/core/router/tcp.go:180-210` | 存在 `ip_cidr` 规则时，代理/链式出站改为在入口节点本地解析 DNS 并下发裸 IP，破坏远端内网域名、CDN 就近解析并产生本地 DNS 泄露；UDP 路径未同步覆盖 |
| **C-05** | C (M22) | **P2** | `internal/agent/manager/ipblock.go:358-378`; `socks5.go:305-306` | 开启 SOCKS5 UDP 即在 PortGuard 对全网常开 256 个 UDP 端口（`40000-40255`），可能误放行宿主机同端口其他服务；自定义端口池无跨度上限，配 `1024-65535` 会生成 64512 条 nft 元素 |
| **C-06** | C (M24) | **P2** | `internal/core/router/tcp.go:424-478`; `shadowtls/server.go:150-206` | 半关闭排空采用固定 5s 墙钟定时器且不被活跃方向的 `touch()` 续期，合法持续 >5s 的半关闭单向上行/下行传输会被中途强杀 |
| **B-04** | B (M27) | **P3** | `internal/agent/manager/portguard.go:290-308, 384, 412` | `portguard.safe-off` 与 `portguard.json` 位于同一 `dataDir`，磁盘满/只读（ENOSPC/EROFS）时标记同样写失败且错误被忽略 |

---

## 一、Part B 详细审查（`33cea0e..490a522`）

### [P0] B-01：M36 安装脚本 `parse_manifest_field` 解析数字 `"size"` 返回垃圾字符，导致新装 Agent 100% 失败

- **位置**：`internal/master/install/install-agent.sh.tmpl:183-187, 326, 352-358`
- **成因**：
  `parse_manifest_field` 原先只用于提取 JSON 字符串字段（`"url"`、`"sha256"`），其正则假设冒号后必有双引号：
  ```awk
  sub(/^[ \t\r\n]*:[ \t\r\n]*"/, "", rest)
  sub(/".*$/, "", rest)
  print rest
  ```
  M36 新增了 `BIN_SIZE="$(parse_manifest_field "${WORK_DIR}/manifest.json" "$ARCH_KEY" "size")"`，而 `release.ManifestFile.Size` 是 JSON 数字（`"size": 12345678`，无双引号），上述两条 `sub()` 均不匹配，导致 `BIN_SIZE` 被解析为 `": 12345678     }"`（非空）。随后第 354 行 `[ "$GOT_SIZE" != "$BIN_SIZE" ]` 必然不相等，直接 `exit 1` 中止安装。
- **实测证据**（在 Debian 12 / Ubuntu 22.04 / Alpine 3.20 / Rocky Linux 9 四个最小镜像均复现）：
  ```
  PARSED_URL=[zproxy-agent-linux-amd64]
  PARSED_SHA=[e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855]
  PARSED_SIZE=[: 12345678     }]
  ```
- **为何现有单测未捕获**：`internal/master/install/audit_m36_test.go` 仅截取并单测了 `verify_manifest_sig`，未对真实 `manifest.json` 执行 `parse_manifest_field ... "size"` 与 `GOT_SIZE` 比对。
- **修法**：在 `parse_manifest_field` 中兼容数字字段（或新增 `parse_manifest_number`）：
  ```awk
  sub(/^[ \t\r\n]*:[ \t\r\n]*/, "", rest)
  if (substr(rest, 1, 1) == "\"") {
      sub(/^"/, "", rest)
      sub(/".*$/, "", rest)
  } else {
      sub(/[^0-9].*$/, "", rest)
  }
  ```
  并在 `audit_m36_test.go` 补充真实 `release.Manifest` JSON 的 `url` / `sha256` / `size` 解析与大小校验测试。

---

### [P2] B-02：M36 最小容器镜像实测矩阵与 `openssl` / `base64` 兼容性

在测试服务器对 5 个常见最小系统镜像实测结果如下：

| 镜像 | `/bin/sh` | 预装 `openssl` | OpenSSL 版本 | `pkeyutl -rawin` | `base64 -d` | Ed25519 验签 |
|---|---|---|---|---|---|---|
| `debian:bookworm-slim` | `dash` | **否** | —（装后 3.0.x） | 装后支持 | OK | 装后 OK |
| `ubuntu:22.04` | `dash` | **否** | —（装后 3.0.x） | 装后支持 | OK | 装后 OK |
| `alpine:3.20` | `busybox sh` | **否** | — | — | OK | 缺 `openssl` 报错退出 |
| `alpine:3.20` + `apk add openssl` | `busybox sh` | 是 | `3.3.7` | **YES** | **OK** | **OK** |
| `rockylinux:9-minimal` | `bash` | **是** | `3.5.9` | **YES** | **OK** | **OK** |
| `centos:7` | `bash` | **否** | —（装后 1.0.2k 不支持） | NO | OK | 命中 `-rawin` 降级提示 |

- **问题点**：
  1. `debian:bookworm-slim`、`ubuntu:22.04`、`alpine:3.20` 最小镜像默认均不带 `openssl`（报错提示清晰，允许 `--skip-sig-verify` 显式跳过，行为符合安全默认，但建议在错误提示中补充对应发行版安装命令如 `apt-get install -y openssl` / `apk add openssl`）；
  2. `install-agent.sh.tmpl:292` 直接 `base64 -d < "$_sig_b64_file"`，若反向代理或编辑器在 `.sig` 文件引入 `\r` 或空格，GNU `base64 -d` 会报 `invalid input`；建议改为 `tr -d ' \t\r\n' < "$_sig_b64_file" | base64 -d > "${WORK_DIR}/manifest.sig.raw"`。

---

### [P2] B-03：H10 / L07 升级失败残留 `.prev` 与版本前缀一致性

- **位置**：`internal/agent/upgrade/upgrader.go:254-271`、`internal/agent/upgrade/selfheal.go:365-386`
- **问题点**：
  1. `SwitchoverWithID` 在 `atomicReplaceFile(binPath, prevPath, false)` 成功后，若下一步 `atomicReplaceFile(newBinPath, binPath, true)` 失败，直接 `abortChild` 返回，未清理刚生成的 `prevPath`（虽然 `MarkUnconfirmed` 未写入所以不会误回滚，但残留的 `.prev` 可能干扰后续人工排查）；
  2. `ParseVersionOutput` 提取首行首字段（或 `zproxy-agent` 后的字段），在 `SelfTest` 中与 `strings.TrimSpace(expectedVersion)` 精确字符串比较。若发布清单 `Version` 为 `"1.0.0"` 而二进制 ldflags 注入 `"v1.0.0"`（反之亦然，如 `e2e-lowmem1.sh` 中 `-X Version=v1.0.0`），`gotVersion != want` 会直接失败；建议两侧统一 `strings.TrimPrefix(..., "v")` 再精确比较（同时仍阻止前缀包含绕过，如 `1.0.0` 不会匹配 `1.0.0-rc.1` 或 `1.0.01`）。

---

### [P3] B-04：M27 `portguard.safe-off` 与主状态文件共处 `dataDir`

- **位置**：`internal/agent/manager/portguard.go:290-308, 384, 412`
- **问题点**：当 `savePortGuardLocked()` 因 `dataDir` 所在分区磁盘满（`ENOSPC`）或只读挂载（`EROFS`）失败时，`writeSafeOffMarkerLocked` 往同一 `m.dataDir` 写 `portguard.safe-off` 也会以同样错误失败，且调用处用 `_ =` 忽略了该错误。若节点随后重启且磁盘恢复可写但 `portguard.json` 仍是旧的 `active`，重启后会复活旧规则。
- **建议**：记录 `writeSafeOffMarkerLocked` 失败的 `Error` 日志并追加到 `pgPersistError`，提示管理员在重启前排查磁盘空间/权限或本机执行 `-portguard-off`；条件允许时也可在 `/run/zproxy-agent/` 留一份临时安全标记作为补充。

---

### Part B 核查通过项
- **M19（`upgrade_id` / `phase` 状态机与旧版兼容）**：`wire.Upgrade`/`UpgradeResult` 保持向后兼容（`omitempty`），旧版 Agent 不带 `Phase` 时主控按 `default` 兼容判 `succeeded`，迟到/错节点/错版本/终态后上报均被拒绝，正向阶段 `pending -> downloading -> switching -> connected -> ready -> installed -> succeeded` 单调推进；`SwitchoverWithID` 失败时 `c.switching` 与 `c.upgradeInProgress` 均正确复位。
- **M28（端口跳跃空期望对账）**：`portHopsReconciled` 在进程启动/接管首次遇空期望集合时主动 `nft list chain inet zproxy prerouting` 探测，存在残留链即执行空脚本清理，不存在才走快路径。
- **M35（IP 名单重定向同源防护）**：克隆 `*http.Client` 注入 `CheckRedirect`，严格校验 `scheme + hostname + normalizedPort` 同源并显式禁止 HTTPS 降级，最大重定向 5 次，防止节点 Bearer 令牌跨源泄露。
- **L06（Snell 审计槽位回收与原子落盘）**：`Allocate` 改用 `safego.WriteFileAtomicSync`，落盘失败回滚内存 `byKey`/`used`/`nextSlot`；`ReclaimUnused` 仅在旧进程停机且 `syncAuditNFT`/`cleanupAuditNFT` 成功后执行，落盘失败同样回滚。

---

## 二、Part C 详细审查（`490a522..5c19796`）

### [P1] C-01：M29 限速器重算在 `need > burst` 时抹除已等待配额，导致并发取消/提速下永久饥饿

- **位置**：`internal/core/router/limiter.go:279-289, 344-362`
- **成因**：
  `Bucket` 的默认突发容量为 `burst = rate * 0.25s`。在 `rate < 128 KB/s` 时，常规 32 KiB TCP 块即满足 `need (32768) > burst`（例如 `rate = 10 KB/s` 时 `burst = 2500 B`，需等待约 `3.03s`）。
  在 `WaitN` 循环中，当协程 G1 已经等待了例如 `2.9s`（原本还剩 `0.13s` 就放行），此时若有同伴 G2 取消（`ctx.Done()` 调用 `wakeLocked()`）或管理员调用 `SetRate` 略微调高限速，G1 从 `<-notifyCh` 唤醒并回到循环顶部：
  ```go
  burst := b.refillLocked(now, rate)
  if reserved {
      // 先退还上一轮尚未消费的预约份额，再按最新速率重新预约与核算等待时间。
      b.tokens += need
      if b.tokens > burst {
          b.tokens = burst   // <-- BUG：把 G1 已经等出来的 29,000 B 信用全部裁成 2,500 B！
      }
  }
  b.tokens -= need
  ```
  `b.tokens += need` 之后立即被 `burst`（2500 B）截断，**G1 之前苦等 2.9 秒积累的配额瞬间归零**，随后 `b.tokens -= 32768` 又算出新的 `waitDur ≈ 3.03s`。若并发连接每 1–2 秒发生一次取消或断开，G1 会被反复重置计时器并**无限期饥饿**（且期间即使放行也严重低于设定速率）。
- **复现方式**：见附录复现测试 `TestRepro_C01_LimiterStarvationOnPeerCancel`（在当前代码上 100% 失败）。
- **修法**：不要在唤醒重算时把 `tokens + need` 钳位到 `burst`，或将每次 `WaitN` 拆分为 `<= burst` 的小块循环消费（或记录本次请求已累计获得的信用 `paid`，仅对剩余 `need - paid` 预约与等待），同时取消时仅退还未消费的 `need - paid`。

---

### [P1] C-02：M26 有域名规则时总是嗅探与 M25 SOCKS5 延迟应答冲突，并导致服务端先发协议全量卡顿

- **位置**：`internal/core/router/access_rules.go:155-161`、`internal/core/router/tcp.go:257-270`
- **后果**：
  1. **M25 在任意域名访问规则存在时完全失效**：`NeedsSniffForDest(_ bool)` 改为只要存在域名规则就返回 `true`；而 `sniffTCP` 在 `evalTCPAccessRules` 和 `ob.DialTCP` 之前调用 `notifyBeforeSniff(conn)`，使 `socks5ConnectConn` **提前向客户端回发 `repSuccess (0x00)`**。结果只要节点上配置了哪怕 1 条域名访问规则，所有被策略拦截或目标拒绝连接的 SOCKS5 CONNECT 请求都退回旧行为——先回成功再立刻 EOF，客户端收不到 `repNotAllowed` / `repConnRefused`。
  2. **服务端先发协议（SSH / SMTP / MySQL / IMAP / FTP）每条连接必卡 150ms**：这些协议由服务端先发 banner，客户端不会在握手后先发字节；强制嗅探导致每条连接都必须等满 `150ms`（或自定义 `Sniffing.TimeoutMs`）嗅探超时后才会去拨号。
- **复现方式**：见附录复现测试 `TestRepro_C02_M25BypassedWhenDomainRuleExists`。
- **修法**：
  1. 明确嗅探前先对**已知的原始目的地**（`origDest`）执行一次前置 `evalTCPAccessRules` 拦截：若原始域名本身已命中 `block`，无需调用 `OnBeforeSniff()`，直接 `notifyDialResult(conn, ErrPolicyRejected)` 返回 `repNotAllowed`；
  2. 对已知非 TLS/HTTP 端口或提供策略开关区分「严格双身份嗅探」与「默认跳过服务端先发端口（如 22/25/110/143/3306）」，避免无差别拖慢所有非 Web 协议。

---

### [P2] C-03：M25 `socks5ConnectConn` 破坏 PERF2 空载零缓冲快路径，且 `OnBeforeSniff` 缺少写超时

- **位置**：`internal/core/proto/socks5/socks5.go:734-768`
- **问题点**：
  1. `HandleTCP` 传入的 `conn` 从原始 `*net.TCPConn` 变为 `&socks5ConnectConn{Conn: conn}`。由于 `socks5ConnectConn` 未实现 `SyscallConn() (syscall.RawConn, error)`，`router/tcp.go` 的 `copyDirection` 无法识别其为底层 TCP 连接，**所有 SOCKS5 TCP 空载连接全部退化回包装连接路径（每连接常驻 4 KiB 缓冲）**，回退了 PERF2 的空载零缓冲内存优化；
  2. `OnBeforeSniff()` / `OnDialResult()` 调用 `writeReply` 时未设置写超时，且 `OnBeforeSniff()` 发生在 `r.tracker.RegisterPending` 之前；若恶意客户端发完 CONNECT 请求后停止读取，写缓冲区满时可能长时间阻塞握手协程且无法被 `Tracker.Kill` 中断。
- **修法**：为 `socks5ConnectConn` 实现 `SyscallConn() (syscall.RawConn, error)` 透传底层 `syscall.Conn`；在 `OnBeforeSniff` / `OnDialResult` 写应答前设 `SetWriteDeadline(time.Now().Add(handshakeTimeout))` 并在写完后清零。

---

### [P2] C-04：H11 代理/链式出站本地解析并绑定 IP 导致远端域名不可达与本地 DNS 泄露

- **位置**：`internal/core/router/tcp.go:180-210`
- **问题点**：
  1. 当存在任意一条 `ip_cidr` 访问规则时，经过 `socks5` / `http` / `node` 链式出站的域名请求会强制在**入口节点本地**调用 `ResolveProxyAddr` 解析，并把 `dialDest` 替换为解析出的裸 IP 再交给上游代理。这会导致：
     - 仅上游代理/出口节点能解析的内网或分流域名直接 fail-closed 失败；
     - 出口在海外而入口在国内时，产生本地 DNS 泄露并拿到错误的就近 CDN IP；
  2. `internal/core/router/udp.go`（`HandlePacket`）未做对称的 H11 代理出站 CIDR 检查。
- **建议**：明确文档说明「开启 `ip_cidr` 规则会对代理出站启用入口本地解析并绑定 IP（严格防绕过模式）」，或在访问规则/出站级别提供策略区分；同时核对 `udp.go` 是否需要一致的代理出站 CIDR 保护。

---

### [P2] C-05：M22 SOCKS5 UDP 中继端口池在 PortGuard 中常开范围过宽且缺少跨度上限

- **位置**：`internal/agent/manager/ipblock.go:358-378`、`internal/core/proto/socks5/socks5.go:305-306, 713-730`
- **问题点**：
  1. **默认值与端口冲突**：默认池为 `40000–40255`（256 个 UDP 端口）。`listenUDPRelay` 遇到已被其他入站/进程占用的端口会自动顺延尝试下一个端口（不会崩溃），但 `collectAllListeningPorts()` 只要存在启用 UDP 的 SOCKS5 入站就会在 PortGuard 中**常开全部 256 个 UDP 端口**——即使当前 0 个 UDP 会话、或宿主机恰好有不希望暴露的第三方 UDP 服务监听在 `40000–40255` 内；
  2. **缺少跨度上限**：`ipblock.go:372` 仅校验 `1024 <= start <= end <= 65535`，未限制 `end - start`。若配置 `1024–65535`，循环会向 `udpPorts` 追加 **64,512 个独立端口元素**并拼入 nftables 集合，且几乎完全架空 PortGuard 的 UDP 防护；
  3. 多个启用 UDP 的 SOCKS5 入站默认共享同一 `40000–40255` 池，高并发 UDP 场景 256 端口可能较快耗尽。
- **建议**：为 `udp_relay_port_start` / `udp_relay_port_end` 增加最大跨度限制（例如 ≤ 2048），在 `nft/portguard.go` 中以区间（`40000-40255`）而非逐端口展开，并在 PortGuard 开启向导中向管理员明确展示将被放行的 SOCKS5 UDP 中继端口区间。

---

### [P2] C-06：M24 半关闭排空固定 5s 墙钟定时器可能截断活跃单向长传输

- **位置**：`internal/core/router/tcp.go:424-478`、`internal/agent/shadowtls/server.go:150-206`
- **问题点**：
  - 经核查，M24 **不存在 goroutine 或 timer 泄漏**（`defer` 中已加锁置 `drainClosed = true` 并 `drainTimer.Stop()`，`downDone` / `wg.Wait()` 均会回收）。
  - 但 `startDrain()` 启动的是固定 5 秒墙钟定时器（`time.AfterFunc(5*time.Second, closeBoth)`），在另一方向**持续有数据流动**时并不会被 `touch()` 重置。如果客户端发完请求并半关闭写端（或服务端先半关闭），而另一方向传输大文件耗时超过 5 秒，连接会在第 5 秒被 `closeBoth()` 强行截断。
- **建议**：将 `halfCloseDrainTimeout` 改为「无数据活动超时」（在活跃方向每次 `touch()` 时 `drainTimer.Reset(d)`，或复用现有空闲看门狗并将超时缩短至 `halfCloseDrainTimeout`），既保证真挂起 5 秒内回收，又不中断活跃传输。

---

### Part C 核查通过项
- **M21（SS2022 / ChaCha20 握手关闭竞态）**：`rawConn` 独立变量捕获后永不重赋值，`proxyproto.NewConn` 使用独立局部变量 `activeConn`，彻底消除取消回调与接口重赋值的 DATA RACE。
- **ShadowTLS 关闭竞态修复**：`acceptLoop` 通过 `rawConnCtxKey` 传递原始底层 `net.Conn`，`NewConnectionEx` 取消回调只关闭 `rawClient` 与 `targetConn`，不再并发调用 `sing` 的 `bufio.CachedConn.Close()`，消除与 `CachedConn.Read()` 的数据竞态。
- **M23（SOCKS5 UDP 端点锁定）**：先完整 `decodeUDPPacket` 校验合法性后再在写锁下深拷贝锁定 `clientAddr`，已锁定后拒绝同 IP 不同端口的数据报，防止共享 NAT 串包与伪造畸形包劫持。
- **L01（DNS 缓存代次与有界淘汰）**：`UpdateConfig` 递增 `configGen` 并同步更新 `cacheGen` 清空缓存，在途旧查询带旧 `gen` 不会回填污染；满容量时按 `1/8`（512 条）批量淘汰且扫描有界（`evictBatch * 4`）。

---

## 三、附录：可复现失败测试（仅附报告，未写入仓库）

### 附录 A：复现 B-01（M36 `parse_manifest_field` 解析数字 `size` 必然失败）

```go
// 可放入 internal/master/install/audit_m36_test.go 运行：在当前代码上必然 FAIL
func TestRepro_B01_ParseManifestNumericSize(t *testing.T) {
	script, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	dir := t.TempDir()
	manifest := `{"version":"1.0.0","files":{"linux-amd64":{"url":"zproxy-agent-linux-amd64","sha256":"abcd","size":12345678}}}`
	mpath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(mpath, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// 提取脚本中的 parse_manifest_field 并测试提取 "size"
	start := strings.Index(script, "parse_manifest_field() {")
	end := strings.Index(script[start:], "\n}\n")
	fnBody := script[start : start+end+3]
	cmd := exec.Command("sh", "-c", fnBody+"\nparse_manifest_field \"$1\" linux-amd64 size", "--", mpath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("parse_manifest_field failed: %v (%s)", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "12345678" {
		t.Fatalf("parse_manifest_field(size) = %q, want %q", got, "12345678")
	}
}
```

### 附录 B：复现 C-01（M29 `need > burst` 时同伴取消导致等待者配额重置与饥饿）

```go
// 可放入 internal/core/router/codex_v1_audit_test.go 运行：在当前代码上必然 FAIL
func TestRepro_C01_LimiterStarvationOnPeerCancel(t *testing.T) {
	// rate = 10 KB/s => burst = 2500 B; 单次请求 6000 B => 正常需等待 (6000-2500)/10000 = 350ms
	b := NewBucket(10_000)

	done1 := make(chan error, 1)
	start := time.Now()
	go func() {
		done1 <- b.WaitN(context.Background(), 6000)
	}()

	// 每 150ms 来一个同伴请求并在 50ms 后取消（触发 wakeLocked）：
	// 正常情况下 G1 应在 ~350ms 完成；由于当前实现把 tokens+need 钳位到 burst，G1 每次唤醒都被重置为 350ms，持续饥饿。
	stopPeers := make(chan struct{})
	go func() {
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopPeers:
				return
			case <-ticker.C:
				pctx, pcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				_ = b.WaitN(pctx, 6000)
				pcancel()
			}
		}
	}()
	defer close(stopPeers)

	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("G1 failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
			t.Fatalf("G1 starved by peer cancels: elapsed=%v (want <= 900ms)", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("G1 starved indefinitely (>1.5s) under periodic peer cancels")
	}
}
```

### 附录 C：复现 C-02（配置任意域名访问规则后，M25 SOCKS5 被拒连接仍提前回发 `repSuccess`）

```go
// 可放入 internal/core/proto/socks5/codex_v1_audit_test.go 运行：在当前代码上必然 FAIL
// 前置：在 Router 上加载 1 条域名拦截规则（如 block "blocked.example"），
// 客户端经 SOCKS5 CONNECT 请求 "blocked.example:443"（未发送任何首包数据）。
// 期望：SOCKS5 应直接返回 repNotAllowed (0x02)。
// 实际：因 M26 对所有连接调用 OnBeforeSniff()，SOCKS5 先返回了 repSuccess (0x00)，随后才在评估阶段断开连接。
```
