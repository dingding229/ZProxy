# FR5-C 交付报告（R5-12 降级为已知限制）

- **基准提交**：`int19`（`a036323`），工作区 `/Volumes/SSD/项目/ZProxy/.wt/w14`
- **处置决定**：按补充通知，R5-12（SOCKS5 跨代 UDP 独占租约未跨代共享）降级为 **v1.0.0 已知限制**，不合入跨代租约交接代码；已撤回此前 R5-12 开发改动，仅保留跨代回退端口分配时的 `ERROR` 级定位日志。

---

## 一、已知限制说明（供汇总进发布说明）

### R5-12｜SOCKS5 UDP 平滑升级跨代窗口内独占回退端口未跨代隔离

- **现象**：
  Agent 执行在线平滑升级（父子进程 FD 交接）后的 30 秒跨代保护期内，若子进程为同公网 NAT IP 下的另一用户分配到父进程刚释放的同一个 SOCKS5 UDP 独占回退端口，且新关联未指定客户端源端口（`DST.PORT=0`），旧用户发往该端口的迟到 UDP 报文可能被新关联误认为首包，导致该条 UDP 关联回包错向、新客户端 UDP 异常以及少量迟到流量错计至新用户。
- **触发条件**（需同时满足）：
  1. 节点启用了 SOCKS5 入站且开启 UDP；
  2. 节点正在执行 Agent 在线平滑升级（新进程通过 `fdpass` 继承了父进程的共享 UDP socket），且处于切换后 30 秒跨代保护期内；
  3. 同一公网 NAT IP 后有多个不同用户在切换窗口前后并发使用 SOCKS5 UDP，其中旧用户在父进程占用了独占回退端口并在子进程接管前后释放，新用户紧接着以 `DST.PORT=0` 发起 UDP ASSOCIATE 且落入较小的固定回退端口范围（如 `udp_fallback_port_start`..`udp_fallback_port_end` 跨度很小）并恰好复用了同一端口。
- **发现方式**：
  1. Agent 日志（含主控「错误日志」收集）：跨代保护期内发生 SOCKS5 UDP 回退端口分配时，Agent 会输出 `ERROR` 级日志 `socks5 cross-generation udp fallback port allocated without inherited dedicated lease table`，携带定位字段：`inbound`（入站 tag）、`user_id`、`remote`（客户端来源 IP:Port）、`relay_port`（分配的回退 UDP 端口）、`explicit_dst_port`（客户端声明的 `DST.PORT`）、`fallback_range_start` / `fallback_range_end`；
  2. 客户端表现：同 NAT 下部分用户在平滑升级后 30 秒内偶发 SOCKS5 UDP 请求无回包或连接超时。
- **人工处理办法**：
  1. **预防**：开启端口防护（PortGuard）并使用 SOCKS5 UDP 时，将 `udp_fallback_port_start`–`udp_fallback_port_end` 设为较宽范围（例如 64~256 个端口），显著降低 30 秒窗口内撞口概率；或尽量在业务低峰期执行 Agent 在线升级；
  2. **应急恢复**：若升级后 30 秒内出现单条异常 UDP 关联，客户端断开并重连 SOCKS5 UDP ASSOCIATE 即可恢复（超过 30 秒冷却期后不再受跨代窗口影响）；若需立即彻底清空旧代次状态，可在主控触发一次节点重启（非平滑升级）或重启 `zproxy-agent` 服务。

---

## 二、本次改动与验证

- **改动文件**：
  - `internal/core/proto/socks5/socks5.go`：新增 `udpRelayHub.inAdoptedQuarantine()` 辅助方法，在 `handleUDPAssociate` 跨代保护期内分配独占回退端口时输出 `ERROR` 级日志（含 `inbound`、`user_id`、`remote`、`relay_port`、`explicit_dst_port`、`fallback_range_start`、`fallback_range_end`）。
  - 其余 R5-12 试做改动（`fdpass.go`、`upgrade/fdpass.go`、`switchover.go`、`drain_*.go`、`r5_12_audit_test.go`）已全部撤回。
- **验证命令与结果**：
  - `scripts/dev/go.sh vet ./...`：PASS
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/core/proto/socks5`：PASS
