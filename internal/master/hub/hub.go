package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/wire"

	"github.com/coder/websocket"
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
	buildErrors      []wire.InboundError
	certSkipNotified map[string]time.Time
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
	store                  *store.Store
	certResolver           configbuild.CertResolver
	outboundDecryptor      configbuild.OutboundDecryptor
	onTrafficApplied       func(ctx context.Context, nodeID int64, items []wire.TrafficItem)
	onNodePublicIP         func(ctx context.Context, nodeID int64)
	tokenKey               []byte
	log                    *slog.Logger
	now                    func() time.Time
	sendQueueSize          int
	handshakeTimeout       time.Duration
	pingInterval           time.Duration
	onlineTimeout          time.Duration
	onlineUserTimeout      time.Duration
	heartbeatSec           int
	trafficSec             int
	configSelfHealInterval time.Duration
	configSelfHealStale    time.Duration

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup
	bgSem      chan struct{}

	cfgSyncMu sync.Mutex
	cfgSyncs  map[int64]*nodeConfigSync

	mu            sync.RWMutex
	closed        bool
	sessions      map[int64]*session
	states        map[int64]*nodeState
	onlineUsers   map[int64]nodeOnlineEntry
	authEpoch     uint64
	authRevokeSeq uint64
	nodeAuthGen   map[int64]uint64

	logBroker         *LogBroker
	onlineIP          *onlineIPManager
	reportScopes      *nodeScopeHistory
	lastActiveMu      sync.Mutex
	lastActiveTouch   map[int64]int64 // userID -> last touched unix sec (throttled 60s, capped)
	onAgentOnline     func(ctx context.Context, nodeID int64)
	onIPBlockReport   func(ctx context.Context, nodeID int64, nodeName string, rep wire.IPBlockReport)
	onIPListReport    func(ctx context.Context, nodeID int64, nodeName string, rep wire.IPListReport)
	onPortGuardOnline func(nodeID int64)
	onPortGuardReport func(ctx context.Context, nodeID int64, nodeName string, rep wire.PortGuardReport)
	onLogReport       func(ctx context.Context, nodeID int64, nodeName string, rep wire.LogReport)
	reqSeq            atomic.Uint64
}

// filterUsersForLastActiveTouch 过滤 60 秒内已写过 last_active_at 的用户，避免高频上报反复写 users 表。
func (h *Hub) filterUsersForLastActiveTouch(userIDs []int64, activeAt int64) []int64 {
	const minStep int64 = 60
	const maxEntries = 20000
	h.lastActiveMu.Lock()
	defer h.lastActiveMu.Unlock()
	if h.lastActiveTouch == nil {
		h.lastActiveTouch = make(map[int64]int64, min(len(userIDs), 256))
	} else if len(h.lastActiveTouch) > maxEntries {
		cutoff := activeAt - minStep
		for uid, ts := range h.lastActiveTouch {
			if ts < cutoff {
				delete(h.lastActiveTouch, uid)
			}
		}
		if len(h.lastActiveTouch) > maxEntries {
			clear(h.lastActiveTouch)
		}
	}
	var out []int64
	for _, uid := range userIDs {
		if uid <= 0 {
			continue
		}
		if prev, ok := h.lastActiveTouch[uid]; ok && activeAt-prev < minStep {
			continue
		}
		h.lastActiveTouch[uid] = activeAt
		out = append(out, uid)
	}
	return out
}

// ResetLastActiveTouch 清空 last_active_at 节流缓存（数据库恢复后调用）。
func (h *Hub) ResetLastActiveTouch() {
	if h == nil {
		return
	}
	h.lastActiveMu.Lock()
	clear(h.lastActiveTouch)
	h.lastActiveMu.Unlock()
}

func (h *Hub) SetOnAgentOnline(fn func(ctx context.Context, nodeID int64)) {
	h.mu.Lock()
	h.onAgentOnline = fn
	h.mu.Unlock()
}

// SetOnIPBlockReport 注册 Agent 上报来源 IP 屏蔽命中与认证失败后的回调（IPBLOCK1）。
func (h *Hub) SetOnIPBlockReport(fn func(ctx context.Context, nodeID int64, nodeName string, rep wire.IPBlockReport)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.onIPBlockReport = fn
	h.mu.Unlock()
}

// SetOnIPListReport 注册 Agent 上报 IP 名单状态与命中后的回调（IPLIST1）。
func (h *Hub) SetOnIPListReport(fn func(ctx context.Context, nodeID int64, nodeName string, rep wire.IPListReport)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.onIPListReport = fn
	h.mu.Unlock()
}

// SetOnPortGuardOnline 注册节点建立新会话时的同步轻量回调（PORTGUARD1），
// 在 readLoop 启动前同步执行，确保重连后首次 port_guard.report 必能识别为重连态。
func (h *Hub) SetOnPortGuardOnline(fn func(nodeID int64)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.onPortGuardOnline = fn
	h.mu.Unlock()
}

// SetOnPortGuardReport 注册 Agent 上报端口防护状态与丢弃统计后的回调（PORTGUARD1）。
func (h *Hub) SetOnPortGuardReport(fn func(ctx context.Context, nodeID int64, nodeName string, rep wire.PortGuardReport)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.onPortGuardReport = fn
	h.mu.Unlock()
}

func New(st *store.Store, log *slog.Logger, opts ...Option) *Hub {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		store:                  st,
		log:                    log,
		now:                    time.Now,
		sendQueueSize:          defaultSendQueueSize,
		handshakeTimeout:       defaultHandshakeTimeout,
		pingInterval:           defaultPingInterval,
		onlineTimeout:          defaultOnlineTimeout,
		onlineUserTimeout:      defaultOnlineUserTimeout,
		heartbeatSec:           defaultHeartbeatSec,
		trafficSec:             defaultTrafficSec,
		baseCtx:                ctx,
		baseCancel:             cancel,
		bgSem:                  make(chan struct{}, 64),
		sessions:               make(map[int64]*session),
		states:                 make(map[int64]*nodeState),
		onlineUsers:            make(map[int64]nodeOnlineEntry),
		nodeAuthGen:            make(map[int64]uint64),
		onlineIP:               newOnlineIPManager(),
		reportScopes:           newNodeScopeHistory(),
		configSelfHealInterval: defaultConfigSelfHealInterval,
		configSelfHealStale:    defaultConfigSelfHealStale,
		cfgSyncs:               make(map[int64]*nodeConfigSync),
	}
	for _, opt := range opts {
		opt(h)
	}
	h.logBroker = NewLogBroker(func(nodeID int64, req wire.LogsTail) error {
		return h.Send(nodeID, wire.TypeLogsTail, req)
	})
	h.startConfigSelfHealLoop()
	h.startStaleUpgradeReaperLoop()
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
		defer safego.Recover(h.log, name)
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
	h.mu.RLock()
	authEpoch := h.authEpoch
	revokeSeqBefore := h.authRevokeSeq
	h.mu.RUnlock()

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

	// H08：捕获与本次 DB 鉴权绑定的 (authEpoch, nodeAuthGen)；若查库期间发生过撤销，重新校验 DB 确认未失效。
	var nodeAuthGen uint64
	authBound := false
	for attempt := 0; attempt < 3; attempt++ {
		h.mu.RLock()
		curEpoch := h.authEpoch
		curRevokeSeq := h.authRevokeSeq
		curNodeGen := h.nodeAuthGen[node.ID]
		h.mu.RUnlock()
		if curEpoch == authEpoch && curRevokeSeq == revokeSeqBefore {
			nodeAuthGen = curNodeGen
			authBound = true
			break
		}
		authEpoch = curEpoch
		revokeSeqBefore = curRevokeSeq
		fresh, ferr := h.store.GetNode(r.Context(), node.ID)
		if ferr != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if subtle.ConstantTimeCompare([]byte(fresh.TokenHash), []byte(gotHash)) != 1 || !fresh.Enabled {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		node = fresh
	}
	if !authBound {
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
	if !h.isAuthGenCurrent(node.ID, authEpoch, nodeAuthGen) {
		_ = conn.Close(websocket.StatusPolicyViolation, "token revoked or node disabled")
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
	// M19 / R6-03：新进程发送目标版本 hello 仅推进到 connected；
	// 非目标版本 hello 时仅在确认 Agent 未执行该任务（新端 ActiveUpgradeID 不匹配，或旧端超 30 分钟无进展）时才收敛 failed 释放槽。
	upgraded := h.reconcileUpgradeOnHello(node, hello, nowTime)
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

	// 2. 注册会话（踢掉同节点旧连接；与撤销串行化，旧代次不可注册或覆盖新代次）。
	sess := newSession(h, node.ID, node.Name, clientIP, node.ReportedIPv4, node.ReportedIPv6, conn, nowTime)
	for _, capName := range hello.Capabilities {
		switch capName {
		case wire.CapTrafficV2:
			sess.hasTrafficV2 = true
		case wire.CapUpgradeV2:
			sess.hasUpgradeV2 = true
		case wire.CapUpgradeBindV1:
			sess.hasUpgradeBindV1 = true
		}
	}
	sess.activeUpgradeID = hello.ActiveUpgradeID
	sess.activeUpgradeTaskUID = hello.ActiveUpgradeTaskUID
	sess.authEpoch = authEpoch
	sess.authGen = nodeAuthGen
	// FA-A-H01：在 registerSession 暴露会话之前先把 welcome 入队，确保并发 Send/NotifyConfigChanged 绝不会抢在 welcome 之前发送。
	welcome := wire.Welcome{
		NodeID:               node.ID,
		NodeName:             node.Name,
		ServerTime:           h.now().Unix(),
		HeartbeatIntervalSec: h.heartbeatSec,
		TrafficIntervalSec:   h.trafficSec,
		Capabilities:         []string{wire.CapLogReport, wire.CapTrafficV2, wire.CapAccessControlStrict, wire.CapUpgradeV2, wire.CapUpgradeBindV1},
	}
	if err := sess.sendMessage(wire.TypeWelcome, "", welcome); err != nil {
		h.log.Warn("enqueue welcome failed", "node_id", node.ID, "err", err)
		sess.close(websocket.StatusInternalError, "enqueue welcome failed")
		return
	}
	if !h.registerSession(sess) {
		sess.close(websocket.StatusPolicyViolation, "token revoked or master shutting down")
		return
	}
	h.setRemoteIP(node.ID, clientIP)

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

	// 3. 发送初始 config.apply（welcome 已在 registerSession 前入队为首帧）。
	if err := h.pushInitialConfig(sess.ctx, node.ID, sess); err != nil {
		return
	}

	h.PushOnlineIPPolicyToNode(node.ID)
	h.mu.RLock()
	onOnline := h.onAgentOnline
	onPGOnline := h.onPortGuardOnline
	h.mu.RUnlock()
	if onPGOnline != nil {
		onPGOnline(node.ID)
	}
	if onOnline != nil {
		sctx := sess.ctx
		nid := node.ID
		h.mu.RLock()
		closed := h.closed
		if !closed {
			h.wg.Add(1)
		}
		h.mu.RUnlock()
		if !closed {
			go func() {
				defer h.wg.Done()
				defer safego.Recover(h.log, "agent.online", "node_id", nid)
				onOnline(sctx, nid)
			}()
		}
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

func (h *Hub) isAuthGenCurrent(nodeID int64, epoch, gen uint64) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed || epoch != h.authEpoch {
		return false
	}
	return gen == h.nodeAuthGen[nodeID]
}

func (h *Hub) registerSession(sess *session) bool {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return false
	}
	if sess.authEpoch != h.authEpoch || sess.authGen != h.nodeAuthGen[sess.nodeID] {
		h.mu.Unlock()
		return false
	}
	old := h.sessions[sess.nodeID]
	if old != nil && (old.authEpoch > sess.authEpoch || (old.authEpoch == sess.authEpoch && old.authGen > sess.authGen)) {
		h.mu.Unlock()
		return false
	}
	h.sessions[sess.nodeID] = sess
	// X07.1：替换旧会话时同步清理按节点的在线态，避免新 Agent 空载跳过空包导致旧在线用户残留。
	if old != nil {
		delete(h.onlineUsers, sess.nodeID)
		if st := h.states[sess.nodeID]; st != nil {
			st.forwardHealth = nil
		}
	}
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

// legacyStaleUpgradeTimeout 是旧版 Agent（未声明 upgrade.bind.v1，无法在 hello 中报告 ActiveUpgradeID）
// 处于 pending/downloading/switching 且无进展时的兜底收敛超时（R6-03）。
var legacyStaleUpgradeTimeout = 30 * time.Minute

// staleUpgradeCheckInterval 是主控后台周期复核超时升级任务的扫描间隔（FR7-J）。
var staleUpgradeCheckInterval = 1 * time.Minute

func (h *Hub) startStaleUpgradeReaperLoop() {
	interval := staleUpgradeCheckInterval
	if interval <= 0 {
		interval = 1 * time.Minute
	}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-h.baseCtx.Done():
				return
			case <-ticker.C:
				safego.Run(h.log, "hub.stale_upgrade_reaper", func() {
					h.reapStaleUpgradesOnce(h.now())
				})
			}
		}
	}()
}

// reapStaleUpgradesOnce 扫描仍处于 pending/downloading/switching 的活跃升级任务并按原身份条件收敛超时任务（FR7-J）：
// - 旧版兼容未绑定任务：超过 legacyStaleUpgradeTimeout（默认 30 分钟）无进展即条件更新为 failed 释放槽；
// - 强绑定任务：依据在线会话 hello 声明的 ActiveUpgradeID/ActiveUpgradeTaskUID 判定（仅在派发后重连且未报告执行本任务时收敛）；
// - 绝不误释放已推进至 connected/ready/installed 的任务。
func (h *Hub) reapStaleUpgradesOnce(now time.Time) {
	if h.store == nil || h.baseCtx.Err() != nil {
		return
	}
	tasks, err := h.store.ListActiveUpgradesInStates(h.baseCtx, []string{
		store.UpgradeStatePending,
		store.UpgradeStateDownloading,
		store.UpgradeStateSwitching,
	})
	if err != nil {
		if h.baseCtx.Err() == nil {
			h.log.Warn("reap stale upgrades: list active tasks failed", "err", err)
		}
		return
	}
	if len(tasks) == 0 {
		return
	}
	timeoutSec := int64(legacyStaleUpgradeTimeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 1800
	}
	curInst := h.store.CurrentDBInstanceID()
	for _, u := range tasks {
		if h.baseCtx.Err() != nil {
			return
		}
		isUnboundLegacy := u.TaskUID == "" && u.DBInstanceID == "" && u.ExpectedSHA256 == ""
		var (
			shouldReap bool
			reason     string
		)
		if isUnboundLegacy {
			if u.StartedAt > 0 && now.Unix()-u.StartedAt >= timeoutSec {
				shouldReap = true
				reason = fmt.Sprintf("legacy compatible upgrade timed out after %s in state %s without progress; slot released",
					legacyStaleUpgradeTimeout, u.State)
			}
		} else {
			h.mu.RLock()
			sess := h.sessions[u.NodeID]
			h.mu.RUnlock()
			if sess != nil && sess.isOnline(now, h.onlineTimeout) && sess.hasUpgradeBindV1 && sess.connectedAt.Unix() > u.StartedAt {
				sameActive := sess.activeUpgradeID == u.ID &&
					(u.TaskUID == "" || strings.TrimSpace(sess.activeUpgradeTaskUID) == u.TaskUID)
				if !sameActive {
					shouldReap = true
					reason = fmt.Sprintf("bound upgrade in state %s is not active on reconnected agent; slot released", u.State)
				}
			}
		}
		if !shouldReap {
			continue
		}
		reaped, rerr := h.store.ReapStaleAgentUpgradeTx(h.baseCtx, curInst, u.ID, u.State, u.TaskUID, reason)
		if rerr != nil {
			if h.baseCtx.Err() == nil {
				h.log.Warn("reap stale upgrade failed",
					"node_id", u.NodeID, "upgrade_id", u.ID, "task_uid", u.TaskUID, "state", u.State, "err", rerr)
			}
			continue
		}
		if reaped {
			h.log.Warn("reaped stale upgrade task; slot released",
				"node_id", u.NodeID, "upgrade_id", u.ID, "task_uid", u.TaskUID, "prev_state", u.State, "target_version", u.TargetVersion)
		}
	}
}

func helloHasCapability(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// reconcileUpgradeOnHello 在 Agent 握手阶段核对节点最新升级任务状态（M19 / R6-03）：
// - 目标版本连上：pending/downloading/switching 推进至 connected；
// - 非目标版本连上且处于 pending/downloading/switching：
//   * 若 Agent 声明 upgrade.bind.v1 且 hello.ActiveUpgradeID 仍匹配当前任务：保持在途（慢下载短暂断线重连不得误判失败）；
//   * 若 Agent 声明 upgrade.bind.v1 且未在执行该任务：立即收敛为 failed 释放互斥槽；
//   * 若旧版 Agent 未声明 upgrade.bind.v1：仅在任务已超过 legacyStaleUpgradeTimeout（默认 30 分钟）无进展时才收敛为 failed。
func (h *Hub) reconcileUpgradeOnHello(node store.Node, hello wire.Hello, nowTime time.Time) bool {
	latest, err := h.store.GetLatestAgentUpgrade(h.baseCtx, node.ID)
	if err != nil {
		return false
	}
	if normalizeUpgradeVersion(latest.TargetVersion) == normalizeUpgradeVersion(hello.AgentVersion) {
		switch latest.State {
		case store.UpgradeStatePending, store.UpgradeStateDownloading, store.UpgradeStateSwitching:
			if _, uerr := h.store.TransitionAgentUpgradeStateTx(h.baseCtx, store.UpgradeTransitionInput{
				UpgradeID:       latest.ID,
				TaskUID:         latest.TaskUID,
				DBInstanceID:    latest.DBInstanceID,
				NodeID:          node.ID,
				Version:         hello.AgentVersion,
				Phase:           wire.UpgradePhaseConnected,
				TargetState:     store.UpgradeStateConnected,
				Message:         "agent connected with target version",
				Finished:        false,
				CurrentDBInstID: h.store.CurrentDBInstanceID(),
			}); uerr != nil {
				h.log.Warn("update upgrade state to connected on hello failed",
					"node_id", node.ID, "upgrade_id", latest.ID, "err", uerr)
			}
			return true
		case store.UpgradeStateConnected, store.UpgradeStateReady, store.UpgradeStateInstalled:
			return true
		case store.UpgradeStateSucceeded:
			return latest.FinishedAt > 0 && nowTime.Unix()-latest.FinishedAt <= 120
		default:
			return false
		}
	}

	if strings.TrimSpace(hello.AgentVersion) == "" {
		return false
	}
	switch latest.State {
	case store.UpgradeStatePending, store.UpgradeStateDownloading, store.UpgradeStateSwitching:
		hasBind := helloHasCapability(hello.Capabilities, wire.CapUpgradeBindV1)
		if hasBind {
			// 新版 Agent 会在 hello 中声明正在执行的升级任务；若仍在执行本任务，绝不因短暂断线误判失败。
			sameActive := hello.ActiveUpgradeID == latest.ID &&
				(latest.TaskUID == "" || strings.TrimSpace(hello.ActiveUpgradeTaskUID) == latest.TaskUID)
			if sameActive {
				h.log.Info("agent reconnected with old version while upgrade is still active; keeping task in progress",
					"node_id", node.ID, "upgrade_id", latest.ID, "task_uid", latest.TaskUID,
					"state", latest.State, "agent_version", hello.AgentVersion, "target_version", latest.TargetVersion)
				return false
			}
		} else {
			// 旧版 Agent 无法上报 ActiveUpgradeID，仅超过 30 分钟无进展时才收敛释放槽。
			timeoutSec := int64(legacyStaleUpgradeTimeout.Seconds())
			if timeoutSec <= 0 {
				timeoutSec = 1800
			}
			if latest.StartedAt <= 0 || nowTime.Unix()-latest.StartedAt < timeoutSec {
				h.log.Info("legacy agent reconnected with old version within stale window; keeping upgrade task",
					"node_id", node.ID, "upgrade_id", latest.ID, "state", latest.State,
					"agent_version", hello.AgentVersion, "target_version", latest.TargetVersion)
				return false
			}
		}

		failMsg := fmt.Sprintf("agent reconnected with non-target version %s (expected %s) and upgrade is not active; slot released",
			hello.AgentVersion, latest.TargetVersion)
		if tr, uerr := h.store.TransitionAgentUpgradeStateTx(h.baseCtx, store.UpgradeTransitionInput{
			UpgradeID:       latest.ID,
			TaskUID:         latest.TaskUID,
			DBInstanceID:    latest.DBInstanceID,
			NodeID:          node.ID,
			Version:         latest.TargetVersion,
			Phase:           wire.UpgradePhaseFailed,
			TargetState:     store.UpgradeStateFailed,
			Message:         failMsg,
			Finished:        true,
			CurrentDBInstID: h.store.CurrentDBInstanceID(),
		}); uerr != nil {
			h.log.Warn("converge non-target hello upgrade to failed failed",
				"node_id", node.ID, "upgrade_id", latest.ID, "err", uerr)
		} else if tr.Status == store.UpgradeTransitionApplied {
			h.log.Warn("converged stale upgrade to failed on non-target version hello; slot released",
				"node_id", node.ID, "upgrade_id", latest.ID, "prev_state", latest.State,
				"agent_version", hello.AgentVersion, "target_version", latest.TargetVersion)
		}
	}
	return false
}

// Online 判断节点是否在线：会话存在，且 45 秒内收到过心跳。
