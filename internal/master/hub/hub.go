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
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/alerts"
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
	RemoteIP        string             `json:"remote_ip,omitempty"`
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
	heartbeat        *wire.Heartbeat
	configResult     *wire.ConfigResult
	remoteIP         string
	forwardHealth    map[int64]wire.ForwardHealth
	outboundStatuses []wire.OutboundStatus
	metrics          []MetricPoint
	peakHour         int64
	peakRx           uint64
	peakTx           uint64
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

func WithCertResolver(r configbuild.CertResolver) Option {
	return func(h *Hub) {
		h.certResolver = r
	}
}

func WithOutboundDecryptor(d configbuild.OutboundDecryptor) Option {
	return func(h *Hub) {
		h.outboundDecryptor = d
	}
}

// WithOnTrafficApplied 注册流量入库成功（applied=true）后的回调，用于触发套餐状态机增量判定。
func WithOnTrafficApplied(fn func(ctx context.Context, nodeID int64, items []wire.TrafficItem)) Option {
	return func(h *Hub) {
		h.onTrafficApplied = fn
	}
}

// WithTokenKey 注入节点令牌加密子密钥（用于老节点重连时回填 token_enc）。
func WithTokenKey(key []byte) Option {
	return func(h *Hub) {
		if len(key) > 0 {
			h.tokenKey = append([]byte(nil), key...)
		}
	}
}

// SetTokenKey 运行时设置节点令牌加密子密钥（便于测试或由 Server 注入）。
func (h *Hub) SetTokenKey(key []byte) {
	if len(key) == 0 {
		return
	}
	h.mu.Lock()
	h.tokenKey = append([]byte(nil), key...)
	h.mu.Unlock()
}

// SetOnNodePublicIP 注册节点上报公网 IP 后的回调（如 NF1 补全空名称入站）。
func (h *Hub) SetOnNodePublicIP(fn func(ctx context.Context, nodeID int64)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.onNodePublicIP = fn
	h.mu.Unlock()
}

type Hub struct {
	store             *store.Store
	certResolver      configbuild.CertResolver
	outboundDecryptor configbuild.OutboundDecryptor
	onTrafficApplied  func(ctx context.Context, nodeID int64, items []wire.TrafficItem)
	onNodePublicIP    func(ctx context.Context, nodeID int64)
	tokenKey          []byte
	log               *slog.Logger
	now               func() time.Time
	sendQueueSize     int
	handshakeTimeout  time.Duration
	pingInterval      time.Duration
	onlineTimeout     time.Duration
	onlineUserTimeout time.Duration
	heartbeatSec      int
	trafficSec        int

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup
	bgSem      chan struct{}

	mu          sync.RWMutex
	closed      bool
	sessions    map[int64]*session
	states      map[int64]*nodeState
	onlineUsers map[int64]nodeOnlineEntry

	logBroker     *LogBroker
	onlineIP      *onlineIPManager
	onAgentOnline func(ctx context.Context, nodeID int64)
	reqSeq        atomic.Uint64
}

func (h *Hub) SetOnAgentOnline(fn func(ctx context.Context, nodeID int64)) {
	h.mu.Lock()
	h.onAgentOnline = fn
	h.mu.Unlock()
}

func New(st *store.Store, log *slog.Logger, opts ...Option) *Hub {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		store:             st,
		log:               log,
		now:               time.Now,
		sendQueueSize:     defaultSendQueueSize,
		handshakeTimeout:  defaultHandshakeTimeout,
		pingInterval:      defaultPingInterval,
		onlineTimeout:     defaultOnlineTimeout,
		onlineUserTimeout: defaultOnlineUserTimeout,
		heartbeatSec:      defaultHeartbeatSec,
		trafficSec:        defaultTrafficSec,
		baseCtx:           ctx,
		baseCancel:        cancel,
		bgSem:             make(chan struct{}, 64),
		sessions:          make(map[int64]*session),
		states:            make(map[int64]*nodeState),
		onlineUsers:       make(map[int64]nodeOnlineEntry),
		onlineIP:          newOnlineIPManager(),
	}
	for _, opt := range opts {
		opt(h)
	}
	h.logBroker = NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
		return h.Send(nodeID, wire.TypeLogsTail, req)
	})
	return h
}

// spawnAsync 在 Hub 生命周期内受控派生后台任务；若 Hub 已关闭或并发槽满则跳过并记录日志。
func (h *Hub) spawnAsync(name string, fn func()) {
	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	select {
	case h.bgSem <- struct{}{}:
		h.wg.Add(1)
	default:
		h.mu.RUnlock()
		h.log.Warn("hub async worker pool saturated, dropping task", "task", name)
		return
	}
	h.mu.RUnlock()

	go func() {
		defer h.wg.Done()
		defer func() { <-h.bgSem }()
		fn()
	}()
}

// closeSessionsConcurrently 并发关闭一批会话，避免慢连接串行放大关闭耗时。
func closeSessionsConcurrently(sessions []*session, code websocket.StatusCode, reason string) {
	if len(sessions) == 0 {
		return
	}
	var wg sync.WaitGroup
	wg.Add(len(sessions))
	for _, s := range sessions {
		go func(sess *session) {
			defer wg.Done()
			sess.close(code, reason)
		}(s)
	}
	wg.Wait()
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
	if h.logBroker != nil {
		h.logBroker.CloseAll()
	}
	closeSessionsConcurrently(sessions, websocket.StatusGoingAway, "master shutting down")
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

	// 老节点回填：认证成功且 token_enc 为空时，用派生子密钥加密保存，便于详情页直接展示安装命令。
	if node.TokenEnc == "" {
		h.mu.RLock()
		tkey := h.tokenKey
		h.mu.RUnlock()
		if len(tkey) > 0 {
			if enc, eerr := auth.EncryptSecret(tkey, []byte(token)); eerr == nil {
				if berr := h.store.BackfillNodeTokenEnc(h.baseCtx, node.ID, enc); berr != nil {
					h.log.Warn("backfill node token_enc failed", "node_id", node.ID, "err", berr)
				}
			}
		}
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
	if err := h.store.UpdateNodeCapabilities(h.baseCtx, node.ID, hello.Capabilities); err != nil {
		h.log.Warn("update node capabilities failed", "node_id", node.ID, "err", err)
	}
	// 若该节点有进行中的升级任务且新连上的版本与目标一致，自动标记为 succeeded
	upgraded := false
	if latest, err := h.store.GetLatestAgentUpgrade(h.baseCtx, node.ID); err == nil {
		if latest.State == store.UpgradeStatePending || latest.State == store.UpgradeStateDownloading || latest.State == store.UpgradeStateSwitching {
			if latest.TargetVersion == hello.AgentVersion {
				_ = h.store.UpdateAgentUpgradeState(h.baseCtx, latest.ID, store.UpgradeStateSucceeded, "agent reconnected with target version", true)
				upgraded = true
			}
		} else if latest.State == store.UpgradeStateSucceeded && latest.FinishedAt > 0 && nowTime.Unix()-latest.FinishedAt <= 120 {
			upgraded = true
		}
	}
	if !upgraded && node.AppliedRev > 0 && hello.Revision == 0 {
		alerts.Emit(h.baseCtx, alerts.Event{
			Type:     alerts.EventKernelCrash,
			Severity: alerts.SeverityCritical,
			Subject: alerts.Subject{
				Kind: "node",
				ID:   strconv.FormatInt(node.ID, 10),
				Name: node.Name,
			},
			Message: fmt.Sprintf("节点 %s 的 Agent 疑似异常退出并重启（已应用版本 %d 重置为 0）", node.Name, node.AppliedRev),
			Fields: map[string]string{
				"previous_rev":  strconv.FormatInt(node.AppliedRev, 10),
				"agent_version": hello.AgentVersion,
			},
		})
	}

	// 2. 注册会话（踢掉同节点旧连接）。
	h.setRemoteIP(node.ID, clientIP)
	sess := newSession(h, node.ID, node.Name, clientIP, node.ReportedIPv4, node.ReportedIPv6, conn, nowTime)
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

	cfgApply, err := configbuild.BuildForNodeWithOptions(sess.ctx, h.store, node.ID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		h.log.Error("build initial config failed", "node_id", node.ID, "err", err)
	} else if err := sess.sendMessage(wire.TypeConfigApply, "", cfgApply); err != nil {
		h.log.Warn("send initial config failed", "node_id", node.ID, "err", err)
		return
	}

	h.PushOnlineIPPolicyToNode(node.ID)
	h.mu.RLock()
	onOnline := h.onAgentOnline
	h.mu.RUnlock()
	if onOnline != nil {
		sctx := sess.ctx
		nid := node.ID
		h.spawnAsync("agent.online", func() {
			onOnline(sctx, nid)
		})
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
		if st := h.states[sess.nodeID]; st != nil {
			st.forwardHealth = nil
		}
		h.mu.Unlock()
		if h.logBroker != nil {
			h.logBroker.NodeDisconnected(sess.nodeID)
		}
		return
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
	var remoteIP string
	if st != nil {
		remoteIP = st.remoteIP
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
		RemoteIP:        remoteIP,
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
	if st := h.states[nodeID]; st != nil {
		st.forwardHealth = nil
	}
	h.mu.Unlock()
	if h.logBroker != nil {
		h.logBroker.NodeDisconnected(nodeID)
	}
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
	if h.logBroker != nil {
		h.logBroker.NodeDisconnected(nodeID)
	}
	if sess != nil {
		sess.close(websocket.StatusPolicyViolation, "node deleted")
	}
}

// KickAll 断开所有已连接的 Agent 会话并清除内存中的节点状态（数据库恢复后调用）。
func (h *Hub) KickAll() {
	h.mu.Lock()
	sessions := make([]*session, 0, len(h.sessions))
	for _, sess := range h.sessions {
		sessions = append(sessions, sess)
	}
	clear(h.sessions)
	clear(h.states)
	clear(h.onlineUsers)
	h.mu.Unlock()

	if h.logBroker != nil {
		h.logBroker.CloseAll()
	}
	if h.onlineIP != nil {
		h.onlineIP.Reset()
	}
	closeSessionsConcurrently(sessions, websocket.StatusGoingAway, "database restored")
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
	cfgApply, err := configbuild.BuildForNodeWithOptions(ctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		h.log.Error("notify config changed: build failed", "node_id", nodeID, "err", err)
		return
	}
	if err := sess.sendMessage(wire.TypeConfigApply, "", cfgApply); err != nil {
		h.log.Warn("notify config changed: send failed", "node_id", nodeID, "err", err)
	}
}

// ForwardRuntime 返回指定节点上单条转发规则的运行状态（ok / error / offline）与最近一次健康检查快照。
func (h *Hub) ForwardRuntime(nodeID, forwardID int64) (status string, errMsg string, health []wire.TargetHealth) {
	now := h.now()
	tag := fmt.Sprintf("fwd-%d", forwardID)

	h.mu.RLock()
	defer h.mu.RUnlock()

	sess := h.sessions[nodeID]
	if sess == nil || !sess.isOnline(now, h.onlineTimeout) {
		return "offline", "", nil
	}
	status = "ok"
	st := h.states[nodeID]
	if st == nil {
		return status, "", nil
	}
	if st.configResult != nil {
		prefix := tag + "-"
		for _, e := range st.configResult.Errors {
			if e.Tag == tag || strings.HasPrefix(e.Tag, prefix) {
				status = "error"
				errMsg = e.Error
				break
			}
		}
	}
	if fh, ok := st.forwardHealth[forwardID]; ok && len(fh.Targets) > 0 {
		health = append([]wire.TargetHealth(nil), fh.Targets...)
	}
	return status, errMsg, health
}

func (h *Hub) setHeartbeat(nodeID int64, hb wire.Heartbeat) (bool, int64) {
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
	hr := store.HourStartUnix(t)
	var recordPeak bool

	h.mu.Lock()
	st := h.states[nodeID]
	if st == nil {
		st = &nodeState{}
		h.states[nodeID] = st
	}
	cp := hb
	if len(hb.ForwardHealth) > 0 {
		fhMap := make(map[int64]wire.ForwardHealth, len(hb.ForwardHealth))
		fhSlice := make([]wire.ForwardHealth, len(hb.ForwardHealth))
		for i, fh := range hb.ForwardHealth {
			fhCopy := wire.ForwardHealth{
				ForwardID: fh.ForwardID,
				Targets:   append([]wire.TargetHealth(nil), fh.Targets...),
			}
			fhSlice[i] = fhCopy
			if cur, exists := fhMap[fh.ForwardID]; exists {
				cur.Targets = append(cur.Targets, fh.Targets...)
				fhMap[fh.ForwardID] = cur
			} else {
				fhMap[fh.ForwardID] = fhCopy
			}
		}
		cp.ForwardHealth = fhSlice
		st.forwardHealth = fhMap
	} else {
		st.forwardHealth = nil
	}
	if len(hb.Outbounds) > 0 {
		cp.Outbounds = append([]wire.OutboundStatus(nil), hb.Outbounds...)
		st.outboundStatuses = append([]wire.OutboundStatus(nil), hb.Outbounds...)
	} else {
		st.outboundStatuses = nil
	}
	st.heartbeat = &cp

	if hb.NetRxBps > 0 || hb.NetTxBps > 0 {
		if hr != st.peakHour {
			st.peakHour = hr
			st.peakRx = hb.NetRxBps
			st.peakTx = hb.NetTxBps
			recordPeak = true
		} else if hb.NetRxBps > st.peakRx || hb.NetTxBps > st.peakTx {
			if hb.NetRxBps > st.peakRx {
				st.peakRx = hb.NetRxBps
			}
			if hb.NetTxBps > st.peakTx {
				st.peakTx = hb.NetTxBps
			}
			recordPeak = true
		}
	}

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
	return recordPeak, hr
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
	remoteIP string
	conn     *websocket.Conn
	ctx      context.Context
	cancel   context.CancelFunc
	sendCh   chan []byte

	closeOnce sync.Once

	mu                sync.Mutex
	lastHeartbeatAt   time.Time
	lastDBSeenAt      time.Time
	lastReportedV4    string
	lastReportedV6    string
	reportedIPChecked bool
	pending           map[string]chan wire.Envelope
}

func newSession(h *Hub, nodeID int64, nodeName, remoteIP, reportedV4, reportedV6 string, conn *websocket.Conn, now time.Time) *session {
	ctx, cancel := context.WithCancel(h.baseCtx)
	return &session{
		hub:            h,
		nodeID:         nodeID,
		nodeName:       nodeName,
		remoteIP:       remoteIP,
		conn:           conn,
		ctx:            ctx,
		cancel:         cancel,
		sendCh:         make(chan []byte, h.sendQueueSize),
		lastDBSeenAt:   now,
		lastReportedV4: reportedV4,
		lastReportedV6: reportedV6,
		pending:        make(map[string]chan wire.Envelope),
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
	case wire.TypeOnlineIPReport:
		rep, err := wire.DecodeData[wire.OnlineIPReport](env)
		if err != nil {
			s.hub.log.Warn("decode online_ip.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		sctx, nid := s.ctx, s.nodeID
		s.hub.spawnAsync("online_ip.report", func() {
			s.hub.RecordOnlineIPReport(sctx, nid, rep)
		})

	case wire.TypeAccessRuleHits:
		hits, err := wire.DecodeData[wire.AccessRuleHits](env)
		if err != nil {
			s.hub.log.Warn("decode access_rule.hits failed", "node_id", s.nodeID, "err", err)
			return
		}
		if len(hits.Hits) > MaxAccessRuleHits {
			s.hub.log.Warn("access_rule.hits truncated", "node_id", s.nodeID, "orig", len(hits.Hits), "limit", MaxAccessRuleHits)
			hits.Hits = hits.Hits[:MaxAccessRuleHits]
		}
		sctx, nid, nname := s.ctx, s.nodeID, s.nodeName
		s.hub.spawnAsync("access_rule.hits", func() {
			s.hub.HandleAccessRuleHits(sctx, nid, nname, hits)
		})

	case wire.TypeHeartbeat:
		hb, err := wire.DecodeData[wire.Heartbeat](env)
		if err != nil {
			s.hub.log.Warn("decode heartbeat failed", "node_id", s.nodeID, "err", err)
			return
		}
		now := s.hub.now()
		recordPeak, peakHour := s.hub.setHeartbeat(s.nodeID, hb)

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
		if recordPeak {
			if err := s.hub.store.RecordNodePeakHourly(s.ctx, s.nodeID, peakHour, hb.NetRxBps, hb.NetTxBps); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("record node peak hourly failed", "node_id", s.nodeID, "err", err)
			}
		}

		// 处理 Agent 上报的公网 IPv4 / IPv6（仅当值变化时写库；地址为空或非法时自动填入）。
		s.handleReportedPublicIPs(hb.PublicIPv4, hb.PublicIPv6, now.Unix())

		// 网卡累计差值入库与服务器额度实时评估（仅在收到非零网卡累计值时写入）
		if hb.NetRxTotal > 0 || hb.NetTxTotal > 0 {
			loc := s.hub.store.LoadTimezone(s.ctx)
			drx, dtx, err := s.hub.store.RecordNodeNetCounters(s.ctx, s.nodeID, hb.NetRxTotal, hb.NetTxTotal, now.Unix(), loc)
			if err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("record node net counters failed", "node_id", s.nodeID, "err", err)
			} else if drx > 0 || dtx > 0 {
				if res, qerr := s.hub.store.EvaluateNodeQuota(s.ctx, s.nodeID, now, loc); qerr != nil && s.ctx.Err() == nil {
					s.hub.log.Warn("evaluate node quota failed", "node_id", s.nodeID, "err", qerr)
				} else {
					if res.ConfigChanged {
						s.hub.NotifyConfigChanged(s.nodeID)
						if relayNodes, rerr := s.hub.store.ListRangeRelayNodeIDsForLandingNodes(s.ctx, []int64{s.nodeID}); rerr == nil {
							for _, rnid := range relayNodes {
								_, _ = s.hub.store.BumpNodeRevision(s.ctx, rnid)
								s.hub.NotifyConfigChanged(rnid)
							}
						}
					}
					if svc := alerts.DefaultService(); svc != nil {
						svc.CheckNodeQuotaAlerts(s.ctx, s.nodeID)
					}
				}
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
			errParts := make([]string, 0, len(cr.Errors))
			hasCrash := false
			for _, ie := range cr.Errors {
				errParts = append(errParts, ie.Tag+": "+ie.Error)
				low := strings.ToLower(ie.Error)
				if strings.Contains(low, "crash") || strings.Contains(low, "panic") || strings.Contains(low, "exited") || strings.Contains(low, "killed") || strings.Contains(low, "signal") {
					hasCrash = true
				}
			}
			summary := strings.Join(errParts, "; ")
			if summary == "" {
				summary = "unknown error"
			}
			alerts.Emit(s.ctx, alerts.Event{
				Type:     alerts.EventConfigApplyFailed,
				Severity: alerts.SeverityCritical,
				Subject: alerts.Subject{
					Kind: "node",
					ID:   strconv.FormatInt(s.nodeID, 10),
					Name: s.nodeName,
				},
				Message: fmt.Sprintf("节点 %s 配置下发失败（rev=%d）: %s", s.nodeName, cr.Revision, summary),
				Fields: map[string]string{
					"revision": strconv.FormatInt(cr.Revision, 10),
					"errors":   strconv.Itoa(len(cr.Errors)),
				},
			})
			if hasCrash {
				alerts.Emit(s.ctx, alerts.Event{
					Type:     alerts.EventKernelCrash,
					Severity: alerts.SeverityCritical,
					Subject: alerts.Subject{
						Kind: "node",
						ID:   strconv.FormatInt(s.nodeID, 10),
						Name: s.nodeName,
					},
					Message: fmt.Sprintf("节点 %s 内核或子进程异常退出: %s", s.nodeName, summary),
					Fields: map[string]string{
						"revision": strconv.FormatInt(cr.Revision, 10),
					},
				})
			}
		}

	case wire.TypeTrafficReport:
		rep, err := wire.DecodeData[wire.TrafficReport](env)
		if err != nil {
			s.hub.log.Warn("decode traffic.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		masterNow := s.hub.now().Unix()
		rep.Items, rep.Forwards, rep.ConnEvents, rep.Outbounds, rep.RuleHits = truncateTrafficReport(
			s.hub.log, s.nodeID, rep.Seq, rep.Items, rep.Forwards, rep.ConnEvents, rep.Outbounds, rep.RuleHits,
		)
		repTime, clamped := clampReportTime(rep.Time, masterNow)
		if clamped {
			s.hub.log.Warn("traffic report time out of window, using master now",
				"node_id", s.nodeID, "seq", rep.Seq, "reported", rep.Time, "master_now", masterNow)
		}
		for i := range rep.ConnEvents {
			if evTime, evClamped := clampReportTime(rep.ConnEvents[i].Time, masterNow); evClamped {
				rep.ConnEvents[i].Time = evTime
			}
		}

		if len(rep.Online) > MaxOnlineUsers {
			s.hub.log.Warn("traffic report online users truncated", "node_id", s.nodeID, "seq", rep.Seq, "orig", len(rep.Online), "limit", MaxOnlineUsers)
			rep.Online = rep.Online[:MaxOnlineUsers]
		}
		for i := range rep.Online {
			if len(rep.Online[i].IPs) > MaxIPsPerOnlineUser {
				rep.Online[i].IPs = rep.Online[i].IPs[:MaxIPsPerOnlineUser]
			}
		}

		s.hub.setOnlineUsers(s.nodeID, rep.Online)
		if len(rep.Online) > 0 {
			loc := s.hub.store.LoadTimezone(s.ctx)
			if err := s.hub.store.UpsertUserIPDaily(s.ctx, repTime, rep.Online, loc); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("upsert user_ip_daily failed", "node_id", s.nodeID, "err", err)
			}
		}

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
			activeAt := repTime
			if activeAt > masterNow {
				activeAt = masterNow
			}
			if err := s.hub.store.TouchUsersLastActive(s.ctx, activeIDs, activeAt); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("touch users last_active_at failed", "node_id", s.nodeID, "err", err)
			}
		}

		if rep.ConnEventsDropped > 0 {
			s.hub.log.Warn("agent dropped forward conn events", "node_id", s.nodeID, "seq", rep.Seq, "dropped", rep.ConnEventsDropped)
		}

		if rep.Seq > 0 {
			loc := s.hub.store.LoadTimezone(s.ctx)
			applied, err := s.hub.store.IngestTrafficReport(s.ctx, s.nodeID, rep.Seq, repTime, rep.Items, rep.Forwards, rep.ConnEvents, loc, func(tag string) {
				s.hub.log.Warn("traffic report references unknown inbound tag", "node_id", s.nodeID, "tag", tag)
			})
			if err != nil {
				if s.ctx.Err() == nil {
					s.hub.log.Error("ingest traffic failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
				}
				return
			}
			if applied && (len(rep.Outbounds) > 0 || len(rep.RuleHits) > 0) {
				if err := s.hub.store.IngestRoutingStats(s.ctx, s.nodeID, repTime, rep.Outbounds, rep.RuleHits, loc); err != nil && s.ctx.Err() == nil {
					s.hub.log.Warn("ingest routing stats failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
				}
			}
			if applied && len(rep.Items) > 0 && s.hub.onTrafficApplied != nil {
				itemsCopy := append([]wire.TrafficItem(nil), rep.Items...)
				sctx, nid := s.ctx, s.nodeID
				cb := s.hub.onTrafficApplied
				s.hub.spawnAsync("traffic.applied", func() {
					cb(sctx, nid, itemsCopy)
				})
			}
			if applied && len(rep.Items) > 0 {
				if err := s.hub.store.IngestTrafficPeaks(s.ctx, s.nodeID, repTime, rep.Items); err != nil && s.ctx.Err() == nil {
					s.hub.log.Warn("ingest traffic peaks failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
				}
			}
			if err := s.sendMessage(wire.TypeTrafficAck, env.ID, wire.TrafficAck{Seq: rep.Seq}); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("send traffic.ack failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
			}
		}

	case wire.TypeProbeReport:
		rep, err := wire.DecodeData[wire.ProbeReport](env)
		if err != nil {
			s.hub.log.Warn("decode probe.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		if len(rep.Results) == 0 {
			return
		}
		if len(rep.Results) > MaxProbeResults {
			s.hub.log.Warn("probe report results truncated", "node_id", s.nodeID, "orig", len(rep.Results), "limit", MaxProbeResults)
			rep.Results = rep.Results[:MaxProbeResults]
		}
		ts, clamped := clampReportTime(rep.Time, s.hub.now().Unix())
		if clamped {
			s.hub.log.Warn("probe report time out of window, using master now", "node_id", s.nodeID, "reported", rep.Time, "master_now", ts)
		}
		if err := s.hub.store.InsertProbeResults(s.ctx, s.nodeID, ts, rep.Results); err != nil && s.ctx.Err() == nil {
			s.hub.log.Warn("insert probe results failed", "node_id", s.nodeID, "err", err)
		}
		if svc := alerts.DefaultService(); svc != nil {
			svc.RecordProbeResults(s.ctx, s.nodeID, s.nodeName, rep.Results)
		}

	case wire.TypeUpgradeResult:
		res, err := wire.DecodeData[wire.UpgradeResult](env)
		if err != nil {
			s.hub.log.Warn("decode upgrade.result failed", "node_id", s.nodeID, "err", err)
			return
		}
		state := store.UpgradeStateSucceeded
		msg := "upgrade completed"
		if !res.OK {
			msg = res.Error
			if strings.Contains(strings.ToLower(res.Error), "rollback") || strings.Contains(strings.ToLower(res.Error), "rolled_back") {
				state = store.UpgradeStateRolledBack
			} else {
				state = store.UpgradeStateFailed
			}
		}
		if latest, err := s.hub.store.GetLatestAgentUpgrade(s.ctx, s.nodeID); err == nil {
			_ = s.hub.store.UpdateAgentUpgradeState(s.ctx, latest.ID, state, msg, true)
		} else {
			_, _ = s.hub.store.CreateAgentUpgrade(s.ctx, s.nodeID, res.Version, state, msg)
		}
		s.hub.log.Info("agent reported upgrade result", "node_id", s.nodeID, "ok", res.OK, "version", res.Version, "state", state, "error", res.Error)

	case wire.TypeLogsChunk:
		chunk, err := wire.DecodeData[wire.LogsChunk](env)
		if err != nil {
			s.hub.log.Warn("decode logs.chunk failed", "node_id", s.nodeID, "err", err)
			return
		}
		if s.hub.logBroker != nil {
			s.hub.logBroker.Publish(s.nodeID, chunk)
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

func truncateTrafficReport(
	log *slog.Logger,
	nodeID int64,
	seq uint64,
	items []wire.TrafficItem,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
) ([]wire.TrafficItem, []wire.ForwardTraffic, []wire.ConnEvent, []wire.OutboundTraffic, []wire.RuleHit) {
	if len(items) > MaxTrafficItems {
		log.Warn("traffic report items truncated", "node_id", nodeID, "seq", seq, "orig", len(items), "limit", MaxTrafficItems)
		items = items[:MaxTrafficItems]
	}
	if len(forwards) > MaxTrafficForwards {
		log.Warn("traffic report forwards truncated", "node_id", nodeID, "seq", seq, "orig", len(forwards), "limit", MaxTrafficForwards)
		forwards = forwards[:MaxTrafficForwards]
	}
	if len(connEvents) > MaxConnEvents {
		log.Warn("traffic report conn_events truncated", "node_id", nodeID, "seq", seq, "orig", len(connEvents), "limit", MaxConnEvents)
		connEvents = connEvents[:MaxConnEvents]
	}
	if len(outbounds) > MaxTrafficOutbounds {
		log.Warn("traffic report outbounds truncated", "node_id", nodeID, "seq", seq, "orig", len(outbounds), "limit", MaxTrafficOutbounds)
		outbounds = outbounds[:MaxTrafficOutbounds]
	}
	if len(ruleHits) > MaxTrafficRuleHits {
		log.Warn("traffic report rule_hits truncated", "node_id", nodeID, "seq", seq, "orig", len(ruleHits), "limit", MaxTrafficRuleHits)
		ruleHits = ruleHits[:MaxTrafficRuleHits]
	}
	return items, forwards, connEvents, outbounds, ruleHits
}

func (h *Hub) setRemoteIP(nodeID int64, ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	h.mu.Lock()
	st := h.states[nodeID]
	if st == nil {
		st = &nodeState{}
		h.states[nodeID] = st
	}
	st.remoteIP = ip
	h.mu.Unlock()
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
	if changed {
		s.lastReportedV4 = nextV4
		s.lastReportedV6 = nextV6
	}
	s.reportedIPChecked = true
	s.mu.Unlock()

	if !changed && !firstCheck {
		return
	}

	if changed {
		if err := s.hub.store.UpdateNodeReportedIP(s.ctx, s.nodeID, nextV4, nextV6, nowUnix); err != nil && s.ctx.Err() == nil {
			s.hub.log.Warn("update node reported ip failed", "node_id", s.nodeID, "err", err)
			return
		}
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
		return
	}
	curNode, err := s.hub.store.GetNode(s.ctx, s.nodeID)
	if err != nil {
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
			"message":     "节点地址已由 Agent 上报自动填入",
		}, s.remoteIP)
	}
}
