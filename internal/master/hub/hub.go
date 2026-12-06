// Package hub 管理所有 Agent 的 WebSocket 长连接会话、握手、心跳、配置下发与请求/响应配对。
package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	maxMessageSize           = 1 << 20 // 1 MiB
	defaultSendQueueSize     = 64
	defaultHandshakeTimeout  = 10 * time.Second
	defaultPingInterval      = 30 * time.Second
	defaultWriteTimeout      = 10 * time.Second
	defaultOnlineTimeout     = 45 * time.Second
	defaultOnlineUserTimeout = 90 * time.Second
	defaultDBLastSeenMinStep = 60 * time.Second
	defaultHeartbeatSec      = 15
	defaultTrafficSec        = 30
	maxMetricsRingSize       = 300 // > 60 分钟 @ 15 秒心跳
)

var (
	ErrNodeOffline     = errors.New("hub: node offline")
	ErrSendQueueFull   = errors.New("hub: send queue full")
	ErrMessageTooLarge = errors.New("hub: message exceeds 1 MiB")
	ErrHubClosed       = errors.New("hub: closed")
)

// NodeStatus 是主控内存中保存的节点最新在线指标与配置应用结果。
type NodeStatus struct {
	Online          bool               `json:"online"`
	Heartbeat       *wire.Heartbeat    `json:"heartbeat"`
	ConfigResult    *wire.ConfigResult `json:"config_result"`
	LastHeartbeatAt time.Time          `json:"-"`
}

// MetricPoint 是节点心跳速率历史点（供 GET /api/nodes/{id}/metrics）。
type MetricPoint struct {
	T          int64   `json:"t"`
	CPUPct     float64 `json:"cpu_pct"`
	MemUsed    uint64  `json:"mem_used"`
	NetRxBps   uint64  `json:"net_rx_bps"`
	NetTxBps   uint64  `json:"net_tx_bps"`
	ProxyConns int     `json:"proxy_conns"`
}

// UserOnlineNode 表示单个用户在某节点上的在线连接汇总。
type UserOnlineNode struct {
	NodeID int64    `json:"node_id"`
	Conns  int      `json:"conns"`
	IPs    []string `json:"ips"`
}

// UserOnlineSummary 表示单个用户跨节点的在线汇总。
type UserOnlineSummary struct {
	Online bool
	Conns  int
	Nodes  []UserOnlineNode
}

type nodeOnlineEntry struct {
	users     []wire.OnlineUser
	updatedAt time.Time
}

type nodeState struct {
	heartbeat    *wire.Heartbeat
	configResult *wire.ConfigResult
	metrics      []MetricPoint
}

type Option func(*Hub)

func WithNow(fn func() time.Time) Option {
	return func(h *Hub) {
		if fn != nil {
			h.now = fn
		}
	}
}

func WithSendQueueSize(n int) Option {
	return func(h *Hub) {
		if n > 0 {
			h.sendQueueSize = n
		}
	}
}

func WithHandshakeTimeout(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.handshakeTimeout = d
		}
	}
}

func WithPingInterval(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.pingInterval = d
		}
	}
}

func WithOnlineTimeout(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.onlineTimeout = d
		}
	}
}

func WithOnlineUserTimeout(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.onlineUserTimeout = d
		}
	}
}

func WithHeartbeatIntervalSec(sec int) Option {
	return func(h *Hub) {
		if sec > 0 {
			h.heartbeatSec = sec
		}
	}
}

func WithTrafficIntervalSec(sec int) Option {
	return func(h *Hub) {
		if sec > 0 {
			h.trafficSec = sec
		}
	}
}

type Hub struct {
	store            *store.Store
	log              *slog.Logger
	now              func() time.Time
	sendQueueSize    int
	handshakeTimeout time.Duration
	pingInterval      time.Duration
	onlineTimeout     time.Duration
	onlineUserTimeout time.Duration
	heartbeatSec      int
	trafficSec        int

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup

	mu          sync.RWMutex
	closed      bool
	sessions    map[int64]*session
	states      map[int64]*nodeState
	onlineUsers map[int64]nodeOnlineEntry

	reqSeq atomic.Uint64
}

func New(st *store.Store, log *slog.Logger, opts ...Option) *Hub {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		store:            st,
		log:              log,
		now:              time.Now,
		sendQueueSize:    defaultSendQueueSize,
		handshakeTimeout:  defaultHandshakeTimeout,
		pingInterval:      defaultPingInterval,
		onlineTimeout:     defaultOnlineTimeout,
		onlineUserTimeout: defaultOnlineUserTimeout,
		heartbeatSec:      defaultHeartbeatSec,
		trafficSec:        defaultTrafficSec,
		baseCtx:           ctx,
		baseCancel:        cancel,
		sessions:          make(map[int64]*session),
		states:            make(map[int64]*nodeState),
		onlineUsers:       make(map[int64]nodeOnlineEntry),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// Close 优雅关闭所有 Agent 会话并等待协程退出。
func (h *Hub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	sessions := make([]*session, 0, len(h.sessions))
	for _, s := range h.sessions {
		sessions = append(sessions, s)
	}
	h.mu.Unlock()

	h.baseCancel()
	for _, s := range sessions {
		s.close(websocket.StatusGoingAway, "master shutting down")
	}
	h.wg.Wait()
}

// ServeWS 处理 Agent 的 WebSocket 连接请求。clientIP 由外层 HTTP 中间件解析后传入。
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request, clientIP string) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	gotHash := auth.HashToken(token)
	node, err := h.store.GetNodeByTokenHash(r.Context(), gotHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.log.Error("agent auth lookup failed", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if subtle.ConstantTimeCompare([]byte(node.TokenHash), []byte(gotHash)) != 1 || !node.Enabled {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	h.wg.Add(1)
	h.mu.RUnlock()
	defer h.wg.Done()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Agent 非浏览器客户端，不校验 Origin
	})
	if err != nil {
		h.log.Warn("agent ws accept failed", "node_id", node.ID, "node", node.Name, "err", err)
		return
	}
	conn.SetReadLimit(maxMessageSize)

	// 1. 握手：10 秒内必须收到 hello。
	hello, ok := h.handshake(conn, node)
	if !ok {
		return
	}

	sysInfoBytes, err := json.Marshal(hello.SysInfo)
	if err != nil {
		sysInfoBytes = []byte("{}")
	}
	nowTime := h.now()
	if err := h.store.UpdateNodeHello(h.baseCtx, node.ID, hello.AgentVersion, string(sysInfoBytes), nowTime.Unix()); err != nil {
		h.log.Error("update node hello failed", "node_id", node.ID, "err", err)
	}

	// 2. 注册会话（踢掉同节点旧连接）。
	sess := newSession(h, node.ID, node.Name, conn, nowTime)
	if !h.registerSession(sess) {
		sess.close(websocket.StatusGoingAway, "master shutting down")
		return
	}

	h.log.Info("agent connected", "node_id", node.ID, "node", node.Name, "agent_version", hello.AgentVersion, "ip", clientIP)
	h.recordAudit("agent.connect", node.Name, map[string]any{
		"node_id":       node.ID,
		"agent_version": hello.AgentVersion,
	}, clientIP)

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		sess.writeLoop()
	}()

	defer func() {
		sess.close(websocket.StatusNormalClosure, "session ended")
		<-writeDone
		h.unregisterSession(sess)
		h.log.Info("agent disconnected", "node_id", node.ID, "node", node.Name)
		h.recordAudit("agent.disconnect", node.Name, map[string]any{
			"node_id": node.ID,
		}, clientIP)
	}()

	// 3. 发送 welcome 与初始 config.apply。
	welcome := wire.Welcome{
		NodeID:               node.ID,
		NodeName:             node.Name,
		ServerTime:           h.now().Unix(),
		HeartbeatIntervalSec: h.heartbeatSec,
		TrafficIntervalSec:   h.trafficSec,
	}
	if err := sess.sendMessage(wire.TypeWelcome, "", welcome); err != nil {
		h.log.Warn("send welcome failed", "node_id", node.ID, "err", err)
		return
	}

	cfgApply, err := configbuild.BuildForNode(sess.ctx, h.store, node.ID)
	if err != nil {
		h.log.Error("build initial config failed", "node_id", node.ID, "err", err)
	} else if err := sess.sendMessage(wire.TypeConfigApply, "", cfgApply); err != nil {
		h.log.Warn("send initial config failed", "node_id", node.ID, "err", err)
		return
	}

	// 4. 进入读循环。
	sess.readLoop()
}

func (h *Hub) handshake(conn *websocket.Conn, node store.Node) (wire.Hello, bool) {
	ctx, cancel := context.WithTimeout(h.baseCtx, h.handshakeTimeout)
	defer cancel()

	typ, data, err := conn.Read(ctx)
	if err != nil {
		h.log.Warn("agent handshake read failed", "node_id", node.ID, "node", node.Name, "err", err)
		_ = conn.Close(websocket.StatusPolicyViolation, "handshake timeout or error")
		return wire.Hello{}, false
	}
	if typ != websocket.MessageText {
		_ = conn.Close(websocket.StatusUnsupportedData, "expected text message")
		return wire.Hello{}, false
	}
	env, err := wire.Decode(data)
	if err != nil || env.Type != wire.TypeHello {
		h.log.Warn("agent handshake expected hello", "node_id", node.ID, "type", env.Type, "err", err)
		_ = conn.Close(websocket.StatusPolicyViolation, "expected hello")
		return wire.Hello{}, false
	}
	hello, err := wire.DecodeData[wire.Hello](env)
	if err != nil {
		h.log.Warn("agent decode hello failed", "node_id", node.ID, "err", err)
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid hello")
		return wire.Hello{}, false
	}
	if hello.ProtocolVersion != wire.ProtocolVersion {
		h.log.Warn("agent protocol mismatch",
			"node_id", node.ID,
			"expected", wire.ProtocolVersion,
			"got", hello.ProtocolVersion,
		)
		if b, err := wire.Encode(wire.TypeError, env.ID, wire.Error{
			Code:    "protocol_mismatch",
			Message: fmt.Sprintf("protocol version mismatch: expected %d, got %d", wire.ProtocolVersion, hello.ProtocolVersion),
		}); err == nil {
			wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = conn.Write(wctx, websocket.MessageText, b)
			wcancel()
		}
		_ = conn.Close(websocket.StatusPolicyViolation, "protocol_mismatch")
		return wire.Hello{}, false
	}
	return hello, true
}

func (h *Hub) registerSession(sess *session) bool {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return false
	}
	old := h.sessions[sess.nodeID]
	h.sessions[sess.nodeID] = sess
	h.mu.Unlock()

	if old != nil {
		h.log.Info("kicking previous agent session", "node_id", sess.nodeID, "node", sess.nodeName)
		old.close(websocket.StatusPolicyViolation, "replaced by new session")
	}
	return true
}

func (h *Hub) unregisterSession(sess *session) {
	h.mu.Lock()
	if h.sessions[sess.nodeID] == sess {
		delete(h.sessions, sess.nodeID)
		delete(h.onlineUsers, sess.nodeID)
	}
	h.mu.Unlock()
}

func (h *Hub) recordAudit(action, target string, detail any, ip string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := h.store.CreateAuditLog(ctx, "system", action, target, detail, ip); err != nil {
		h.log.Warn("write audit log failed", "action", action, "err", err)
	}
}

// Online 判断节点是否在线：会话存在，且 45 秒内收到过心跳。
func (h *Hub) Online(nodeID int64) bool {
	h.mu.RLock()
	sess := h.sessions[nodeID]
	h.mu.RUnlock()
	if sess == nil {
		return false
	}
	return sess.isOnline(h.now(), h.onlineTimeout)
}

// Status 返回节点最近一次心跳与配置应用结果。
func (h *Hub) Status(nodeID int64) (NodeStatus, bool) {
	h.mu.RLock()
	sess := h.sessions[nodeID]
	st := h.states[nodeID]
	var hbCopy *wire.Heartbeat
	var crCopy *wire.ConfigResult
	if st != nil {
		if st.heartbeat != nil {
			v := *st.heartbeat
			hbCopy = &v
		}
		if st.configResult != nil {
			v := *st.configResult
			if len(v.Errors) > 0 {
				v.Errors = append([]wire.InboundError(nil), v.Errors...)
			}
			crCopy = &v
		}
	}
	h.mu.RUnlock()

	if sess == nil && st == nil {
		return NodeStatus{}, false
	}

	var online bool
	var lastHB time.Time
	if sess != nil {
		lastHB = sess.lastHeartbeat()
		online = !lastHB.IsZero() && h.now().Sub(lastHB) <= h.onlineTimeout
	}
	return NodeStatus{
		Online:          online,
		Heartbeat:       hbCopy,
		ConfigResult:    crCopy,
		LastHeartbeatAt: lastHB,
	}, true
}

// Send 向指定节点异步发送一条消息。
func (h *Hub) Send(nodeID int64, typ wire.Type, payload any) error {
	h.mu.RLock()
	sess := h.sessions[nodeID]
	h.mu.RUnlock()
	if sess == nil {
		return ErrNodeOffline
	}
	return sess.sendMessage(typ, "", payload)
}

// Request 向指定节点发送带 ID 的请求并等待配对响应，超时由 ctx 控制。
func (h *Hub) Request(ctx context.Context, nodeID int64, typ wire.Type, payload any) (wire.Envelope, error) {
	h.mu.RLock()
	sess := h.sessions[nodeID]
	h.mu.RUnlock()
	if sess == nil {
		return wire.Envelope{}, ErrNodeOffline
	}

	reqID := fmt.Sprintf("r-%d", h.reqSeq.Add(1))
	respCh := make(chan wire.Envelope, 1)
	if !sess.registerPending(reqID, respCh) {
		return wire.Envelope{}, ErrNodeOffline
	}
	defer sess.unregisterPending(reqID)

	if err := sess.sendMessage(typ, reqID, payload); err != nil {
		return wire.Envelope{}, err
	}

	select {
	case env := <-respCh:
		return env, nil
	case <-ctx.Done():
		return wire.Envelope{}, ctx.Err()
	case <-sess.ctx.Done():
		return wire.Envelope{}, ErrNodeOffline
	}
}

// Kick 断开指定节点当前会话。
func (h *Hub) Kick(nodeID int64) {
	h.mu.Lock()
	sess := h.sessions[nodeID]
	if sess != nil {
		delete(h.sessions, nodeID)
	}
	delete(h.onlineUsers, nodeID)
	h.mu.Unlock()
	if sess != nil {
		sess.close(websocket.StatusPolicyViolation, "kicked")
	}
}

// Forget 断开指定节点会话并清除内存中保存的节点状态（节点删除时调用）。
func (h *Hub) Forget(nodeID int64) {
	h.mu.Lock()
	sess := h.sessions[nodeID]
	delete(h.sessions, nodeID)
	delete(h.states, nodeID)
	delete(h.onlineUsers, nodeID)
	h.mu.Unlock()
	if sess != nil {
		sess.close(websocket.StatusPolicyViolation, "node deleted")
	}
}

// OnlineUserCount 返回当前各在线节点汇总的去重在线用户数（自动过滤离线节点及超期 90 秒未更新的记录）。
func (h *Hub) OnlineUserCount() int {
	return len(h.OnlineUsersSummary())
}

// OnlineNodeIDs 返回当前所有已连接（且在线）的节点 ID 列表。
func (h *Hub) OnlineNodeIDs() []int64 {
	now := h.now()
	h.mu.RLock()
	out := make([]int64, 0, len(h.sessions))
	for id, sess := range h.sessions {
		if sess.isOnline(now, h.onlineTimeout) {
			out = append(out, id)
		}
	}
	h.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// OnlineUsersSummary 返回所有当前在线用户的跨节点汇总（节点离线或超过 onlineUserTimeout 未收到报告的记录自动忽略）。
func (h *Hub) OnlineUsersSummary() map[int64]UserOnlineSummary {
	now := h.now()
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make(map[int64]UserOnlineSummary)
	for nodeID, entry := range h.onlineUsers {
		sess := h.sessions[nodeID]
		if sess == nil || !sess.isOnline(now, h.onlineTimeout) {
			continue
		}
		if now.Sub(entry.updatedAt) > h.onlineUserTimeout {
			continue
		}
		for _, u := range entry.users {
			if u.Conns <= 0 {
				continue
			}
			sum := out[u.UserID]
			sum.Online = true
			sum.Conns += u.Conns
			ips := append([]string(nil), u.IPs...)
			if ips == nil {
				ips = []string{}
			}
			sum.Nodes = append(sum.Nodes, UserOnlineNode{
				NodeID: nodeID,
				Conns:  u.Conns,
				IPs:    ips,
			})
			out[u.UserID] = sum
		}
	}
	for uid, sum := range out {
		sort.Slice(sum.Nodes, func(i, j int) bool { return sum.Nodes[i].NodeID < sum.Nodes[j].NodeID })
		out[uid] = sum
	}
	return out
}

// UserOnlineNodes 返回单个用户在各在线节点上的连接详情。
func (h *Hub) UserOnlineNodes(userID int64) []UserOnlineNode {
	sum, ok := h.OnlineUsersSummary()[userID]
	if !ok || len(sum.Nodes) == 0 {
		return []UserOnlineNode{}
	}
	return sum.Nodes
}

// Metrics 返回指定节点最近 minutes 分钟（最大 60）的心跳指标序列。
func (h *Hub) Metrics(nodeID int64, minutes int) []MetricPoint {
	if minutes <= 0 {
		minutes = 60
	}
	if minutes > 60 {
		minutes = 60
	}
	cutoff := h.now().Add(-time.Duration(minutes) * time.Minute).Unix()

	h.mu.RLock()
	defer h.mu.RUnlock()
	st := h.states[nodeID]
	if st == nil || len(st.metrics) == 0 {
		return []MetricPoint{}
	}
	out := make([]MetricPoint, 0, len(st.metrics))
	for _, pt := range st.metrics {
		if pt.T >= cutoff {
			out = append(out, pt)
		}
	}
	return out
}

func (h *Hub) setOnlineUsers(nodeID int64, users []wire.OnlineUser) {
	cp := make([]wire.OnlineUser, len(users))
	for i, u := range users {
		cp[i] = wire.OnlineUser{
			UserID: u.UserID,
			Conns:  u.Conns,
			IPs:    append([]string(nil), u.IPs...),
		}
	}
	h.mu.Lock()
	h.onlineUsers[nodeID] = nodeOnlineEntry{
		users:     cp,
		updatedAt: h.now(),
	}
	h.mu.Unlock()
}

// NotifyConfigChanged 重新生成配置；若节点当前有会话连接则立即下发。
func (h *Hub) NotifyConfigChanged(nodeID int64) {
	h.mu.RLock()
	sess := h.sessions[nodeID]
	h.mu.RUnlock()
	if sess == nil {
		return
	}
	ctx, cancel := context.WithTimeout(h.baseCtx, 5*time.Second)
	defer cancel()
	cfgApply, err := configbuild.BuildForNode(ctx, h.store, nodeID)
	if err != nil {
		h.log.Error("notify config changed: build failed", "node_id", nodeID, "err", err)
		return
	}
	if err := sess.sendMessage(wire.TypeConfigApply, "", cfgApply); err != nil {
		h.log.Warn("notify config changed: send failed", "node_id", nodeID, "err", err)
	}
}

func (h *Hub) setHeartbeat(nodeID int64, hb wire.Heartbeat) {
	now := h.now()
	t := hb.Time
	if t <= 0 {
		t = now.Unix()
	}
	pt := MetricPoint{
		T:          t,
		CPUPct:     hb.CPUPct,
		MemUsed:    hb.MemUsed,
		NetRxBps:   hb.NetRxBps,
		NetTxBps:   hb.NetTxBps,
		ProxyConns: hb.ProxyConns,
	}
	cutoff := now.Add(-60 * time.Minute).Unix()

	h.mu.Lock()
	st := h.states[nodeID]
	if st == nil {
		st = &nodeState{}
		h.states[nodeID] = st
	}
	cp := hb
	st.heartbeat = &cp

	st.metrics = append(st.metrics, pt)
	// 按 60 分钟窗口和最大环形容量裁剪
	trimIdx := 0
	for trimIdx < len(st.metrics) && st.metrics[trimIdx].T < cutoff {
		trimIdx++
	}
	if len(st.metrics)-trimIdx > maxMetricsRingSize {
		trimIdx = len(st.metrics) - maxMetricsRingSize
	}
	if trimIdx > 0 {
		trimmed := make([]MetricPoint, len(st.metrics)-trimIdx)
		copy(trimmed, st.metrics[trimIdx:])
		st.metrics = trimmed
	}
	h.mu.Unlock()
}

func (h *Hub) setConfigResult(nodeID int64, cr wire.ConfigResult) {
	h.mu.Lock()
	st := h.states[nodeID]
	if st == nil {
		st = &nodeState{}
		h.states[nodeID] = st
	}
	cp := cr
	if len(cp.Errors) > 0 {
		cp.Errors = append([]wire.InboundError(nil), cp.Errors...)
	}
	st.configResult = &cp
	h.mu.Unlock()
}

// ---------- session ----------

type session struct {
	hub      *Hub
	nodeID   int64
	nodeName string
	conn     *websocket.Conn
	ctx      context.Context
	cancel   context.CancelFunc
	sendCh   chan []byte

	closeOnce sync.Once

	mu              sync.Mutex
	lastHeartbeatAt time.Time
	lastDBSeenAt    time.Time
	pending         map[string]chan wire.Envelope
}

func newSession(h *Hub, nodeID int64, nodeName string, conn *websocket.Conn, now time.Time) *session {
	ctx, cancel := context.WithCancel(h.baseCtx)
	return &session{
		hub:          h,
		nodeID:       nodeID,
		nodeName:     nodeName,
		conn:         conn,
		ctx:          ctx,
		cancel:       cancel,
		sendCh:       make(chan []byte, h.sendQueueSize),
		lastDBSeenAt: now,
		pending:      make(map[string]chan wire.Envelope),
	}
}

func (s *session) close(code websocket.StatusCode, reason string) {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.conn.Close(code, reason)
	})
}

func (s *session) closeNow() {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.conn.CloseNow()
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

func (s *session) writeLoop() {
	pingTicker := time.NewTicker(s.hub.pingInterval)
	defer pingTicker.Stop()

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
					s.hub.log.Debug("agent ws write failed", "node_id", s.nodeID, "err", err)
				}
				s.close(websocket.StatusGoingAway, "write failed")
				return
			}
		case <-pingTicker.C:
			pctx, cancel := context.WithTimeout(s.ctx, defaultWriteTimeout)
			err := s.conn.Ping(pctx)
			cancel()
			if err != nil {
				if s.ctx.Err() == nil {
					s.hub.log.Debug("agent ws ping failed", "node_id", s.nodeID, "err", err)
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
				s.hub.log.Debug("agent ws read ended", "node_id", s.nodeID, "err", err)
			}
			return
		}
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
		s.handleMessage(env)
	}
}

func (s *session) handleMessage(env wire.Envelope) {
	switch env.Type {
	case wire.TypeHeartbeat:
		hb, err := wire.DecodeData[wire.Heartbeat](env)
		if err != nil {
			s.hub.log.Warn("decode heartbeat failed", "node_id", s.nodeID, "err", err)
			return
		}
		now := s.hub.now()
		s.hub.setHeartbeat(s.nodeID, hb)

		var shouldPersist bool
		s.mu.Lock()
		s.lastHeartbeatAt = now
		if now.Sub(s.lastDBSeenAt) >= defaultDBLastSeenMinStep {
			s.lastDBSeenAt = now
			shouldPersist = true
		}
		s.mu.Unlock()

		if shouldPersist {
			if err := s.hub.store.UpdateNodeLastSeen(s.ctx, s.nodeID, now.Unix()); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("update node last_seen failed", "node_id", s.nodeID, "err", err)
			}
		}

	case wire.TypeConfigResult:
		cr, err := wire.DecodeData[wire.ConfigResult](env)
		if err != nil {
			s.hub.log.Warn("decode config.result failed", "node_id", s.nodeID, "err", err)
			return
		}
		s.hub.setConfigResult(s.nodeID, cr)
		if cr.OK {
			if err := s.hub.store.UpdateNodeAppliedRev(s.ctx, s.nodeID, cr.Revision); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("update node applied_rev failed", "node_id", s.nodeID, "err", err)
			}
		} else {
			s.hub.log.Warn("agent config apply reported errors", "node_id", s.nodeID, "revision", cr.Revision, "errors", len(cr.Errors))
		}

	case wire.TypeTrafficReport:
		rep, err := wire.DecodeData[wire.TrafficReport](env)
		if err != nil {
			s.hub.log.Warn("decode traffic.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		s.hub.setOnlineUsers(s.nodeID, rep.Online)

		// 批量更新有流量或在线用户的 last_active_at
		activeIDs := make([]int64, 0, len(rep.Items)+len(rep.Online))
		for _, it := range rep.Items {
			if it.Up > 0 || it.Down > 0 {
				activeIDs = append(activeIDs, it.UserID)
			}
		}
		for _, u := range rep.Online {
			if u.Conns > 0 {
				activeIDs = append(activeIDs, u.UserID)
			}
		}
		if len(activeIDs) > 0 {
			activeAt := rep.Time
			if activeAt <= 0 {
				activeAt = s.hub.now().Unix()
			}
			if err := s.hub.store.TouchUsersLastActive(s.ctx, activeIDs, activeAt); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("touch users last_active_at failed", "node_id", s.nodeID, "err", err)
			}
		}

		if rep.Seq > 0 {
			loc := s.hub.store.LoadTimezone(s.ctx)
			_, err := s.hub.store.IngestTraffic(s.ctx, s.nodeID, rep.Seq, rep.Time, rep.Items, loc, func(tag string) {
				s.hub.log.Warn("traffic report references unknown inbound tag", "node_id", s.nodeID, "tag", tag)
			})
			if err != nil {
				if s.ctx.Err() == nil {
					s.hub.log.Error("ingest traffic failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
				}
				return
			}
			if err := s.sendMessage(wire.TypeTrafficAck, env.ID, wire.TrafficAck{Seq: rep.Seq}); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("send traffic.ack failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
			}
		}

	case wire.TypeError:
		e, err := wire.DecodeData[wire.Error](env)
		if err != nil {
			s.hub.log.Warn("decode agent error failed", "node_id", s.nodeID, "err", err)
			return
		}
		s.hub.log.Warn("agent reported error", "node_id", s.nodeID, "code", e.Code, "message", e.Message)

	default:
		s.hub.log.Warn("ignoring unknown agent message type", "node_id", s.nodeID, "type", env.Type)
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
