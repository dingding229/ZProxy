package manager

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/proto/socks5"
	"zproxy/internal/wire"
)

const (
	ipBlockLoopInterval   = 10 * time.Second
	ipBlockInitialBackoff = 10 * time.Second
	// 15 分钟租约、5 分钟续租，剩余 10 分钟窗口内上限 2 分钟退避可保证过期前重试 7 次以上。
	ipBlockMaxBackoff     = 2 * time.Minute
	ipBlockNFTSyncTimeout = 5 * time.Second
)

func resolveIPBlockLeaseDuration() time.Duration {
	if raw := os.Getenv("ZPROXY_IPBLOCK_LEASE_SEC"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec >= 3 {
			return time.Duration(sec) * time.Second
		}
	}
	return nft.DefaultIPBlockLease
}

func ipBlockLoopTimings(leaseDur time.Duration) (renewDur, tickDur time.Duration) {
	if leaseDur <= 0 {
		leaseDur = nft.DefaultIPBlockLease
	}
	renewDur = leaseDur / 3
	if renewDur < time.Second {
		renewDur = time.Second
	}
	tickDur = ipBlockLoopInterval
	if half := renewDur / 2; half < tickDur {
		tickDur = half
	}
	if tickDur < 500*time.Millisecond {
		tickDur = 500 * time.Millisecond
	}
	return renewDur, tickDur
}

type ipKiller interface {
	KillByIP(match func(netip.Addr) bool)
}

// IPBlocker 返回内核共享的来源 IP 屏蔽器（供单测与内部调用）。
func (m *Manager) IPBlocker() *ipblock.Blocker {
	return m.ipBlocker
}

// LoadIPBlocks 启动监听前从磁盘加载持久化的来源 IP 屏蔽名单。
func (m *Manager) LoadIPBlocks() error {
	if m.ipBlocker == nil {
		return nil
	}
	err := m.ipBlocker.Load()
	m.ensureIPBlockMaintenanceLoop()
	return err
}

// SetMasterPeerIP 记录主控控制连接对端 IP（永不拦截），并在必要时同步 nftables 放行集合。
func (m *Manager) SetMasterPeerIP(ctx context.Context, addr netip.Addr) {
	if m.ipBlocker == nil || !addr.IsValid() {
		return
	}
	prev, had := m.ipBlocker.MasterPeerIP()
	m.ipBlocker.SetMasterPeerIP(addr)
	if !had || prev != addr.Unmap() {
		if m.ipBlocker.ActiveCount() > 0 {
			m.SyncIPBlockNFT(ctx)
		}
		if m.ipListNFT != nil && m.ipListNFT.Active() {
			m.SyncIPListNFT(ctx)
		}
	}
}

// ApplyIPBlocks 整体替换节点来源 IP 屏蔽名单，落盘、原子更新 nftables 并立即断开匹配的现有连接。
func (m *Manager) ApplyIPBlocks(ctx context.Context, apply wire.IPBlockApply) {
	if m.ipBlocker == nil {
		return
	}
	applied, err := m.ipBlocker.Apply(apply)
	if err != nil {
		m.log.Warn("persist ip block list failed", "revision", apply.Revision, "err", err)
	}
	if !applied {
		m.log.Debug("ignoring stale ip_block.apply revision", "revision", apply.Revision)
		return
	}

	m.SyncIPBlockNFT(ctx)
	if m.ipListNFT != nil && m.ipListNFT.Active() {
		// IPBLOCK1 的 Allow（白名单）可能变更，仅增量刷新 inet zproxy_iplist 的 allow 集合（不重装名单）。
		m.SyncIPListNFT(ctx)
	}
	m.ensureIPBlockMaintenanceLoop()
	m.killBlockedConnections()
}

func (m *Manager) killBlockedConnections() {
	if m.ipBlocker == nil {
		return
	}
	match := m.ipBlocker.IsBlocked
	if m.tracker != nil {
		m.tracker.KillByIP(match)
	}
	if m.forwards != nil {
		m.forwards.KillByIP(match)
	}
	if m.snellMgr != nil {
		m.snellMgr.KillByIP(match)
	}

	m.mu.Lock()
	var killers []ipKiller
	for _, cur := range m.inbounds {
		if k, ok := cur.inbound.(ipKiller); ok {
			killers = append(killers, k)
		}
	}
	for _, inb := range m.drainingInbounds {
		if k, ok := inb.(ipKiller); ok {
			killers = append(killers, k)
		}
	}
	m.mu.Unlock()
	for _, k := range killers {
		k.KillByIP(match)
	}
}

// SyncIPBlockNFT 将当前生效屏蔽名单与全部 ZProxy 监听端口原子同步到 inet zproxy_ipblock 表。
// 使用独立超时上下文，避免主控会话断连瞬间中断进行中的 nftables 事务。
func (m *Manager) SyncIPBlockNFT(_ context.Context) {
	defer m.ensureIPBlockMaintenanceLoop()
	if m.ipBlocker == nil || m.ipBlockNFT == nil {
		return
	}
	m.ipBlockSyncMu.Lock()
	defer m.ipBlockSyncMu.Unlock()

	nftCtx, cancel := context.WithTimeout(context.Background(), ipBlockNFTSyncTimeout)
	defer cancel()

	tcpPorts, udpPorts := m.collectAllListeningPorts()
	v4, v6, allowV4, allowV6, earliestExpiry := m.ipBlocker.ActiveSnapshot()
	isEmpty := (len(v4) == 0 && len(v6) == 0) || (len(tcpPorts) == 0 && len(udpPorts) == 0)
	drained, err := m.ipBlockNFT.Sync(nftCtx, tcpPorts, udpPorts, v4, v6, allowV4, allowV6)
	if len(drained) > 0 {
		m.ipBlocker.AddExternalHits(drained)
	}
	if err != nil {
		if errors.Is(err, nft.ErrUnavailable) || errors.Is(err, nft.ErrNoPermission) {
			// 无 nft 或无 CAP_NET_ADMIN：空名单启动清理静默处理，非空名单提示回退到用户态，不刷无限重试。
			if isEmpty {
				m.log.Debug("skip nftables ipblock cleanup without nft capability", "err", err)
			} else {
				m.log.Warn("sync nftables ipblock table failed; falling back to user-space only (Snell unaffected without nft)", "err", err)
			}
			m.ipBlockNextExpiry.Store(earliestExpiry)
			m.ipBlockRetryMu.Lock()
			m.ipBlockNeedRetry = false
			m.ipBlockBackoff = 0
			m.ipBlockRetryAt = time.Time{}
			m.ipBlockRetryMu.Unlock()
			return
		}
		m.ipBlockRetryMu.Lock()
		m.ipBlockNeedRetry = true
		maxBO := ipBlockMaxBackoff
		if m.ipBlockLeaseDur > 0 {
			if capByLease := m.ipBlockLeaseDur / 6; capByLease > 0 && capByLease < maxBO {
				maxBO = capByLease
			}
		}
		if maxBO < time.Second {
			maxBO = time.Second
		}
		if m.ipBlockBackoff <= 0 {
			base := m.ipBlockTickDur
			if base <= 0 {
				base = ipBlockInitialBackoff
			}
			if base > maxBO {
				base = maxBO
			}
			m.ipBlockBackoff = base
		} else {
			m.ipBlockBackoff = min(m.ipBlockBackoff*2, maxBO)
		}
		retryIn := m.ipBlockBackoff
		m.ipBlockRetryAt = time.Now().Add(retryIn)
		m.ipBlockRetryMu.Unlock()
		m.log.Warn("sync nftables ipblock table failed; will retry with backoff", "err", err, "retry_in", retryIn)
		return
	}
	m.ipBlockNextExpiry.Store(earliestExpiry)
	if isEmpty {
		m.ipBlockLastSyncUnix.Store(0)
	} else {
		m.ipBlockLastSyncUnix.Store(time.Now().Unix())
	}
	m.ipBlockRetryMu.Lock()
	m.ipBlockNeedRetry = false
	m.ipBlockBackoff = 0
	m.ipBlockRetryAt = time.Time{}
	m.ipBlockRetryMu.Unlock()
}

func (m *Manager) ipBlockNeedsLoop() bool {
	if m.ipBlocker != nil && m.ipBlocker.ActiveCount() > 0 {
		return true
	}
	if m.ipBlockLastSyncUnix.Load() > 0 || m.ipBlockNextExpiry.Load() > 0 {
		return true
	}
	if m.ipListNFT != nil && m.ipListNFT.Active() {
		return true
	}
	m.ipBlockRetryMu.Lock()
	needRetry := m.ipBlockNeedRetry
	m.ipBlockRetryMu.Unlock()
	if needRetry {
		return true
	}
	return m.ipListNeedsMaintenance()
}

func (m *Manager) ensureIPBlockMaintenanceLoop() {
	if m.closed.Load() || m.ipBlocker == nil || m.ipBlockNFT == nil {
		return
	}
	if m.ipBlockNeedsLoop() {
		m.startIPBlockMaintenanceLoop()
	}
}

func (m *Manager) startIPBlockMaintenanceLoop() {
	if m.ipBlocker == nil || m.ipBlockNFT == nil || m.closed.Load() {
		return
	}
	tickDur := m.ipBlockTickDur
	if tickDur <= 0 {
		tickDur = ipBlockLoopInterval
	}
	m.ipBlockLoop.Start(context.Background(), tickDur, func() {
		m.maybeSyncIPBlockNFT()
		m.maybeRenewIPListLease()
	}, m.ipBlockNeedsLoop)
}

func (m *Manager) stopIPBlockMaintenanceLoop() {
	m.ipBlockLoop.Stop()
}

// maybeSyncIPBlockNFT 在条目到期、租约到达续租周期（默认每 5 分钟）或上次 nft Sync 失败到达退避时间时执行一次同步（与主控会话无关）。
func (m *Manager) maybeSyncIPBlockNFT() {
	now := time.Now()
	m.ipBlockRetryMu.Lock()
	needRetry := m.ipBlockNeedRetry
	retryReady := needRetry && !now.Before(m.ipBlockRetryAt)
	m.ipBlockRetryMu.Unlock()

	if needRetry {
		if retryReady {
			m.SyncIPBlockNFT(context.Background())
		}
		return
	}
	if exp := m.ipBlockNextExpiry.Load(); exp > 0 && now.Unix() >= exp {
		m.SyncIPBlockNFT(context.Background())
		return
	}
	if last := m.ipBlockLastSyncUnix.Load(); last > 0 && m.ipBlockNFT != nil && m.ipBlockNFT.LeaseEnabled() {
		renewDur := m.ipBlockRenewDur
		if renewDur <= 0 {
			renewDur = nft.DefaultIPBlockLease / 3
		}
		if leaseRenewDue(now, last, renewDur) {
			m.SyncIPBlockNFT(context.Background())
		}
	}
}

// CollectIPBlockReport 汇总用户态与 nftables 的拦截计数增量及认证失败统计。
func (m *Manager) CollectIPBlockReport(_ context.Context) (wire.IPBlockReport, bool) {
	if m.ipBlocker == nil {
		return wire.IPBlockReport{}, false
	}
	m.maybeSyncIPBlockNFT()
	if m.ipBlockNFT != nil {
		readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		nftHits := m.ipBlockNFT.ReadHits(readCtx)
		cancel()
		if len(nftHits) > 0 {
			m.ipBlocker.AddExternalHits(nftHits)
		}
	}
	return m.ipBlocker.DrainReport()
}

func (m *Manager) collectAllListeningPorts() (tcpPorts, udpPorts []int) {
	m.mu.Lock()
	specs := make([]wire.InboundSpec, 0, len(m.inbounds))
	for _, cur := range m.inbounds {
		specs = append(specs, cur.spec)
	}
	sm := m.snellMgr
	fm := m.forwards
	m.mu.Unlock()

	for _, spec := range specs {
		switch spec.Protocol {
		case wire.ProtoHysteria2:
			if spec.Port > 0 {
				udpPorts = append(udpPorts, spec.Port)
			}
			var hs wire.Hysteria2Settings
			if err := json.Unmarshal(spec.Settings, &hs); err == nil {
				if hs.PortHopStart > 0 && hs.PortHopEnd >= hs.PortHopStart && hs.PortHopEnd-hs.PortHopStart <= 10000 {
					for p := hs.PortHopStart; p <= hs.PortHopEnd; p++ {
						udpPorts = append(udpPorts, p)
					}
				}
			}
		case wire.ProtoSS2022:
			var ss wire.SS2022Settings
			_ = json.Unmarshal(spec.Settings, &ss)
			if ss.Method == "2022-blake3-chacha20-poly1305" {
				for _, u := range spec.Users {
					if u.Port > 0 {
						tcpPorts = append(tcpPorts, u.Port)
						if ss.UDP {
							udpPorts = append(udpPorts, u.Port)
						}
					}
				}
			} else if spec.Port > 0 {
				tcpPorts = append(tcpPorts, spec.Port)
				if ss.UDP {
					udpPorts = append(udpPorts, spec.Port)
				}
			}
		case wire.ProtoSocks5:
			if spec.Port > 0 {
				tcpPorts = append(tcpPorts, spec.Port)
				var s5 wire.Socks5Settings
				_ = json.Unmarshal(spec.Settings, &s5)
				if s5.UDP {
					udpPorts = append(udpPorts, spec.Port)
					// M22：放行 SOCKS5 UDP ASSOCIATE 受控中继端口池，避免 PortGuard 丢弃动态中继端口。
					start, end := socks5.DefaultUDPRelayPortRange()
					var ext struct {
						UDPRelayPortStart int `json:"udp_relay_port_start"`
						UDPRelayPortEnd   int `json:"udp_relay_port_end"`
					}
					_ = json.Unmarshal(spec.Settings, &ext)
					if ext.UDPRelayPortStart >= 1024 && ext.UDPRelayPortEnd <= 65535 && ext.UDPRelayPortEnd >= ext.UDPRelayPortStart {
						start, end = ext.UDPRelayPortStart, ext.UDPRelayPortEnd
					}
					for p := start; p <= end; p++ {
						udpPorts = append(udpPorts, p)
					}
				}
			}
		default:
			if spec.Port > 0 {
				tcpPorts = append(tcpPorts, spec.Port)
				if spec.Protocol == wire.ProtoShadowsocks || xrayInboundUsesUDP(spec) {
					udpPorts = append(udpPorts, spec.Port)
				}
			}
		}
	}

	if sm != nil {
		st, su := sm.ListeningPorts()
		tcpPorts = append(tcpPorts, st...)
		udpPorts = append(udpPorts, su...)
	}
	if fm != nil {
		ft, fu := fm.ListeningPorts()
		tcpPorts = append(tcpPorts, ft...)
		udpPorts = append(udpPorts, fu...)
	}
	return tcpPorts, udpPorts
}

// xrayInboundUsesUDP 判断 Xray 入站是否会监听 UDP 端口。
// ZProxy 的 Xray 入站支持 tcp / ws / grpc / xhttp（不支持 mKCP / QUIC）；
// 其中 xhttp（splithttp）在 TLS 且 ALPN 包含 "h3" 时会开启 HTTP/3（UDP）监听。
func xrayInboundUsesUDP(spec wire.InboundSpec) bool {
	switch spec.Protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
	default:
		return false
	}
	var ts struct {
		Transport wire.TransportSettings `json:"transport"`
		Security  wire.SecuritySettings  `json:"security"`
	}
	if err := json.Unmarshal(spec.Settings, &ts); err != nil {
		return false
	}
	return ts.Transport.Type == "xhttp" && ts.Security.Type == "tls" && slices.Contains(ts.Security.ALPN, "h3")
}
