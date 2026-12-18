package hub

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/wire"

	"github.com/coder/websocket"
)

// ---------- session ----------

type session struct {
	hub         *Hub
	nodeID      int64
	nodeName    string
	agentVersion string
	remoteIP    string
	conn        *websocket.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	sendCh      chan []byte
	connectedAt time.Time
	authEpoch   uint64
	authGen     uint64
	lastRecvAt  atomic.Int64 // 最近一次从 Agent 收到 WS 帧的 unix 纳秒，避免活跃心跳期间重复发 WS Ping

	closeOnce        sync.Once
	disconnectLogged atomic.Bool // DIAGFIX-B1：同一会话的 read/write/ping 断线只计数一次

	mu                sync.Mutex
	lastHeartbeatAt   time.Time
	lastDBSeenAt      time.Time
	lastReportedV4     string
	lastReportedV6     string
	lastLocalAddrsJSON string
	reportedIPChecked  bool
	hasFlushedNet     bool
	lastFlushedRx     uint64
	lastFlushedTx     uint64
	lastNetFlushAt    time.Time
	pending           map[string]chan wire.Envelope
	expiredPending    map[string]time.Time // DIAGFIX-A1：近期已超时/取消的 RPC 请求 ID，用于识别迟到响应（有界+TTL）
}

const (
	expiredPendingTTL = 60 * time.Second
	expiredPendingCap = 256
)

func newSession(h *Hub, nodeID int64, nodeName, remoteIP, reportedV4, reportedV6 string, conn *websocket.Conn, now time.Time) *session {
	ctx, cancel := context.WithCancel(h.baseCtx)
	s := &session{
		hub:                h,
		nodeID:             nodeID,
		nodeName:           nodeName,
		remoteIP:           remoteIP,
		connectedAt:        now,
		conn:               conn,
		ctx:                ctx,
		cancel:             cancel,
		sendCh:             make(chan []byte, h.sendQueueSize),
		lastDBSeenAt:       now,
		lastReportedV4:     reportedV4,
		lastReportedV6:     reportedV6,
		lastLocalAddrsJSON: "[]",
		pending:            make(map[string]chan wire.Envelope),
		expiredPending: make(map[string]time.Time),
	}
	s.lastRecvAt.Store(now.UnixNano())
	return s
}

func (s *session) close(code websocket.StatusCode, reason string) {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.conn != nil {
			_ = s.conn.Close(code, reason)
		}
	})
}

func (s *session) closeNow() {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.conn != nil {
			_ = s.conn.CloseNow()
		}
	})
}

func (s *session) isOnline(now time.Time, timeout time.Duration) bool {
	s.mu.Lock()
	last := s.lastHeartbeatAt
	s.mu.Unlock()
	if last.IsZero() {
		return false
	}
	return now.Sub(last) <= timeout
}

func (s *session) lastHeartbeat() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastHeartbeatAt
}

func (s *session) registerPending(id string, ch chan wire.Envelope) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return false
	}
	s.pending[id] = ch
	return true
}

func (s *session) unregisterPending(id string) {
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
}

// markPendingExpired 在 RPC 请求因 ctx 超时/取消结束时记录请求 ID，以便迟到响应到达时按 Debug 丢弃而非报 unknown。
func (s *session) markPendingExpired(id string) {
	if id == "" {
		return
	}
	now := s.hub.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expiredPending == nil {
		s.expiredPending = make(map[string]time.Time)
	}
	// 先清理已过期的条目
	for k, ts := range s.expiredPending {
		if now.Sub(ts) > expiredPendingTTL {
			delete(s.expiredPending, k)
		}
	}
	// 仍达上限时淘汰最旧的一条，保持有界
	if len(s.expiredPending) >= expiredPendingCap {
		var oldestKey string
		var oldestTS time.Time
		for k, ts := range s.expiredPending {
			if oldestKey == "" || ts.Before(oldestTS) {
				oldestKey = k
				oldestTS = ts
			}
		}
		if oldestKey != "" {
			delete(s.expiredPending, oldestKey)
		}
	}
	s.expiredPending[id] = now
}

// consumeExpiredPending 检查收到的数据帧是否对应近期已过期的 RPC 请求；命中则移除并返回迟到时长。
func (s *session) consumeExpiredPending(env wire.Envelope) (time.Duration, bool) {
	if env.ID == "" {
		return 0, false
	}
	now := s.hub.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.expiredPending[env.ID]
	if !ok {
		return 0, false
	}
	delete(s.expiredPending, env.ID)
	late := now.Sub(ts)
	if late < 0 {
		late = 0
	}
	return late, true
}

func (s *session) deliverPending(env wire.Envelope) bool {
	if env.ID == "" {
		return false
	}
	s.mu.Lock()
	ch, ok := s.pending[env.ID]
	if ok {
		delete(s.pending, env.ID)
	}
	s.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- env:
	default:
	}
	return true
}

func (s *session) sendMessage(typ wire.Type, id string, payload any) error {
	b, err := wire.Encode(typ, id, payload)
	if err != nil {
		return err
	}
	return s.enqueue(b)
}

func (s *session) enqueue(msg []byte) error {
	if len(msg) > maxMessageSize {
		return ErrMessageTooLarge
	}
	select {
	case <-s.ctx.Done():
		return ErrNodeOffline
	default:
	}
	select {
	case s.sendCh <- msg:
		return nil
	case <-s.ctx.Done():
		return ErrNodeOffline
	default:
		s.hub.log.Warn("agent send queue full, disconnecting session", "node_id", s.nodeID, "node", s.nodeName)
		s.closeNow()
		return ErrSendQueueFull
	}
}

const maxConsecutiveSkippedPings = 2 // X10.1：最多连续跳过 2 次，至少每 3 个周期强制发一次 Ping 以发现单向黑洞

func shouldSkipPing(skipped int, lastRecvNano int64, now time.Time, pingInterval time.Duration) bool {
	if skipped >= maxConsecutiveSkippedPings || lastRecvNano <= 0 || pingInterval <= 0 {
		return false
	}
	return now.Sub(time.Unix(0, lastRecvNano)) < pingInterval
}

func (s *session) writeLoop() {
	pingTicker := time.NewTicker(s.hub.pingInterval)
	defer pingTicker.Stop()
	skippedPings := 0

	for {
		select {
		case <-s.ctx.Done():
			return
		case msg := <-s.sendCh:
			wctx, cancel := context.WithTimeout(s.ctx, defaultWriteTimeout)
			err := s.conn.Write(wctx, websocket.MessageText, msg)
			cancel()
			if err != nil {
				if s.ctx.Err() == nil {
					s.hub.logWSDisconnect(s, "write", err)
				}
				s.close(websocket.StatusGoingAway, "write failed")
				return
			}
		case <-pingTicker.C:
			// 若最近一个 pingInterval 内刚收到过 Agent 的心跳或任意业务帧，跳过冗余 WS Ping，
			// 但最多连续跳过 2 次（至少每 3 个周期强制发一次 Ping，X10.1 防止主控→Agent 单向黑洞）。
			if shouldSkipPing(skippedPings, s.lastRecvAt.Load(), time.Now(), s.hub.pingInterval) {
				skippedPings++
				continue
			}
			skippedPings = 0
			pctx, cancel := context.WithTimeout(s.ctx, defaultWriteTimeout)
			err := s.conn.Ping(pctx)
			cancel()
			if err != nil {
				if s.ctx.Err() == nil {
					s.hub.logWSDisconnect(s, "ping", err)
				}
				s.close(websocket.StatusGoingAway, "ping timeout")
				return
			}
		}
	}
}

func (s *session) readLoop() {
	for {
		typ, data, err := s.conn.Read(s.ctx)
		if err != nil {
			if s.ctx.Err() == nil {
				s.hub.logWSDisconnect(s, "read", err)
			}
			return
		}
		s.lastRecvAt.Store(time.Now().UnixNano())
		if typ != websocket.MessageText {
			continue
		}
		env, err := wire.Decode(data)
		if err != nil {
			s.hub.log.Warn("agent message decode failed", "node_id", s.nodeID, "err", err)
			continue
		}
		if s.deliverPending(env) {
			continue
		}
		if late, ok := s.consumeExpiredPending(env); ok {
			s.hub.log.Debug("late rpc response dropped",
				"node_id", s.nodeID,
				"type", env.Type,
				"req_id", env.ID,
				"late_ms", late.Milliseconds(),
			)
			continue
		}
		safego.Run(s.hub.log, "hub.handleMessage", func() {
			s.handleMessage(env)
		}, "node_id", s.nodeID, "type", env.Type)
	}
}

func bearerToken(header string) (string, bool) {
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

const (
	MaxTrafficItems     = 4096
	MaxTrafficForwards  = 4096
	MaxTrafficOutbounds = 4096
	MaxTrafficRuleHits  = 4096
	MaxConnEvents       = 1000
	MaxProbeResults     = 64
	MaxOnlineUsers      = 4096
	MaxIPsPerOnlineUser = 64
	MaxAccessRuleHits   = 4096
	reportTimePastMax   = 7 * 24 * time.Hour
	reportTimeFutureMax = 5 * time.Minute
)

type reportTimeClass int

const (
	reportTimeNormal reportTimeClass = iota
	reportTimeMissing
	reportTimeFuture
	reportTimeTooOld // t < (now - 7d)：超过 Agent 7 天补报窗口（与 H13 8 天授权窗口对齐），保留原时间写明细、不扣当前活跃套餐
)

// classifyReportTime 按 TRAFFIC-V1 / M15 策略分类流量报告时间戳：
// - <=0 或 > now+5m：钳位至 masterNow；
// - [now-7d, now+5m]：保留原始采样时间桶并按当时有效套餐扣费（兼容 H13 8 天授权窗口）；
// - < now-7d：保留原始时间写入明细表，但标记 reportTimeTooOld 跳过当前活跃套餐扣费，绝不静默改记到 masterNow。
func classifyReportTime(reportTime, now int64) (int64, reportTimeClass) {
	if reportTime <= 0 {
		return now, reportTimeMissing
	}
	if reportTime > now+int64(reportTimeFutureMax.Seconds()) {
		return now, reportTimeFuture
	}
	if reportTime < now-int64(reportTimePastMax.Seconds()) {
		return reportTime, reportTimeTooOld
	}
	return reportTime, reportTimeNormal
}

func clampReportTime(reportTime, now int64) (int64, bool) {
	if reportTime <= 0 {
		return now, true
	}
	minT := now - int64(reportTimePastMax.Seconds())
	maxT := now + int64(reportTimeFutureMax.Seconds())
	if reportTime < minT || reportTime > maxT {
		return now, true
	}
	return reportTime, false
}

func isOversizedTrafficReport(rep wire.TrafficReport) bool {
	return len(rep.Items) > MaxTrafficItems ||
		len(rep.Forwards) > MaxTrafficForwards ||
		len(rep.Outbounds) > MaxTrafficOutbounds ||
		len(rep.RuleHits) > MaxTrafficRuleHits
}

func sanitizeReportedIP(raw string, wantV6 bool) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return ""
	}
	if wantV6 && !a.Is6() {
		return ""
	}
	if !wantV6 && !a.Is4() {
		return ""
	}
	return a.String()
}

func (s *session) handleReportedPublicIPs(rawV4, rawV6 string, nowUnix int64) {
	v4 := sanitizeReportedIP(rawV4, false)
	v6 := sanitizeReportedIP(rawV6, true)
	if v4 == "" && v6 == "" {
		return
	}

	s.mu.Lock()
	nextV4 := s.lastReportedV4
	nextV6 := s.lastReportedV6
	if v4 != "" {
		nextV4 = v4
	}
	if v6 != "" {
		nextV6 = v6
	}
	changed := nextV4 != s.lastReportedV4 || nextV6 != s.lastReportedV6
	firstCheck := !s.reportedIPChecked
	s.mu.Unlock()

	if !changed && !firstCheck {
		return
	}

	if changed {
		if err := s.hub.store.UpdateNodeReportedIP(s.ctx, s.nodeID, nextV4, nextV6, nowUnix); err != nil {
			if s.ctx.Err() == nil {
				s.hub.log.Warn("update node reported ip failed", "node_id", s.nodeID, "err", err)
			}
			return
		}
		// FA-A-L02：仅在写库成功后更新会话缓存，避免瞬时 DB 错误导致本会话永久跳过落库。
		s.mu.Lock()
		s.lastReportedV4 = nextV4
		s.lastReportedV6 = nextV6
		s.mu.Unlock()
	}

	s.hub.mu.RLock()
	onPublicIP := s.hub.onNodePublicIP
	s.hub.mu.RUnlock()
	if onPublicIP != nil {
		onPublicIP(s.ctx, s.nodeID)
	}

	// 检查节点当前地址是否为空或非法；若是，自动填入上报的公网 IPv4（无则 IPv6）。
	chosen := nextV4
	if chosen == "" {
		chosen = nextV6
	}
	if chosen == "" {
		s.mu.Lock()
		s.reportedIPChecked = true
		s.mu.Unlock()
		return
	}
	curNode, err := s.hub.store.GetNode(s.ctx, s.nodeID)
	if err != nil {
		if s.ctx.Err() == nil {
			s.hub.log.Warn("get node for address auto-fill failed", "node_id", s.nodeID, "err", err)
		}
		return
	}
	if curNode.Address == "" || !store.IsValidNodeAddress(curNode.Address) {
		if err := s.hub.store.AutoFillNodeAddress(s.ctx, s.nodeID, chosen); err != nil {
			if s.ctx.Err() == nil {
				s.hub.log.Warn("auto-fill node address failed", "node_id", s.nodeID, "err", err)
			}
			return
		}
		s.hub.log.Info("node address auto-filled from agent heartbeat",
			"node_id", s.nodeID, "node", curNode.Name, "old_address", curNode.Address, "address", chosen)
		s.hub.recordAudit("node.address_auto_fill", curNode.Name, map[string]any{
			"node_id":     s.nodeID,
			"old_address": curNode.Address,
			"address":     chosen,
			"message":     "服务器地址已由 Agent 上报自动填入",
		}, s.remoteIP)
	}
	s.mu.Lock()
	s.reportedIPChecked = true
	s.mu.Unlock()
}

// sanitizeLocalAddrs 过滤并规范化 Agent 心跳上报的本机出口地址列表（EGRESSIP）。
func sanitizeLocalAddrs(raw []wire.LocalAddr) []wire.LocalAddr {
	const maxLocalAddrs = 64
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]wire.LocalAddr, 0, min(len(raw), maxLocalAddrs))
	for _, it := range raw {
		a, err := netip.ParseAddr(strings.TrimSpace(it.IP))
		if err != nil || !a.IsValid() || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
			continue
		}
		ipStr := a.String()
		if _, dup := seen[ipStr]; dup {
			continue
		}
		seen[ipStr] = struct{}{}
		family := "ipv4"
		if a.Is6() {
			family = "ipv6"
		}
		scope := strings.ToLower(strings.TrimSpace(it.Scope))
		if scope != "public" && scope != "private" {
			if a.IsPrivate() {
				scope = "private"
			} else {
				scope = "public"
			}
		}
		iface := strings.TrimSpace(it.Iface)
		if len(iface) > 64 {
			iface = iface[:64]
		}
		out = append(out, wire.LocalAddr{
			IP:     ipStr,
			Iface:  iface,
			Family: family,
			Scope:  scope,
		})
		if len(out) >= maxLocalAddrs {
			break
		}
	}
	return out
}

func (s *session) handleReportedLocalAddrs(raw []wire.LocalAddr, reported bool) {
	clean := sanitizeLocalAddrs(raw)
	if clean == nil {
		clean = []wire.LocalAddr{}
	}
	if len(clean) == 0 && !reported {
		return
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return
	}
	nextJSON := string(b)
	s.mu.Lock()
	unchanged := s.lastLocalAddrsJSON == nextJSON
	s.mu.Unlock()
	if unchanged {
		return
	}
	if err := s.hub.store.UpdateNodeLocalAddrs(s.ctx, s.nodeID, nextJSON); err != nil {
		if s.ctx.Err() == nil {
			s.hub.log.Warn("update node local_addrs failed", "node_id", s.nodeID, "err", err)
		}
		return
	}
	s.mu.Lock()
	s.lastLocalAddrsJSON = nextJSON
	s.mu.Unlock()
}
