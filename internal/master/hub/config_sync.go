package hub

import (
	"context"
	"strings"
	"sync"
	"time"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const (
	defaultConfigSelfHealInterval = 60 * time.Second
	defaultConfigSelfHealStale    = 30 * time.Second
	defaultConfigSelfHealMaxBack  = 5 * time.Minute
	certSkipEventDedupWindow      = 10 * time.Minute
)

type nodeConfigSync struct {
	mu               sync.Mutex // 按节点串行化「读库构建 + 入队」，绝不在持有 h.mu 时获取
	coalesceMu       sync.Mutex // 保护以下合并与退避状态
	running          bool
	dirty            bool
	lastSentAt       time.Time
	failCount        int       // Agent 临时应用错误退避计数（M20 / FA-A-M01，与发送失败解耦）
	nextRetry        time.Time // Agent 临时应用错误下次重试时间
	lastApplyFailRev int64     // 最近一次临时应用失败的 revision，版本推进时重置退避
	sendFailCount    int       // 配置构建/发送失败退避计数
	sendNextRetry    time.Time // 配置构建/发送下次重试时间
	permanentFailRev int64     // M20：确定性配置错误导致应用失败的 revision，不再自愈重试直到数据库版本推进
}

func (ns *nodeConfigSync) recordApplyOK() {
	ns.coalesceMu.Lock()
	ns.failCount = 0
	ns.nextRetry = time.Time{}
	ns.lastApplyFailRev = 0
	ns.permanentFailRev = 0
	ns.coalesceMu.Unlock()
}

func (ns *nodeConfigSync) recordApplyFailure(now time.Time, rev int64, permanent bool) {
	ns.coalesceMu.Lock()
	defer ns.coalesceMu.Unlock()
	if permanent {
		ns.permanentFailRev = rev
		ns.failCount = 0
		ns.nextRetry = time.Time{}
		ns.lastApplyFailRev = 0
		return
	}
	ns.permanentFailRev = 0
	if rev > 0 && ns.lastApplyFailRev != 0 && ns.lastApplyFailRev != rev {
		ns.failCount = 0
	}
	ns.lastApplyFailRev = rev
	ns.failCount++
	backoff := 5 * time.Second
	for i := 1; i < ns.failCount && backoff < defaultConfigSelfHealMaxBack; i++ {
		backoff *= 2
	}
	if backoff > defaultConfigSelfHealMaxBack {
		backoff = defaultConfigSelfHealMaxBack
	}
	ns.nextRetry = now.Add(backoff)
}

func (ns *nodeConfigSync) isPermanentlyFailed(rev int64) bool {
	ns.coalesceMu.Lock()
	defer ns.coalesceMu.Unlock()
	return rev > 0 && ns.permanentFailRev == rev
}

// configErrorClass 表示单条配置应用错误的结构化分类（R2-20）。
// 仅当明确命中确定性配置语法/语义错误时归为 configErrPermanent；
// 其余未知或运行期/持久化错误均保守按可重试处理，避免因未命中英文关键字而永久卡死。
type configErrorClass int

const (
	configErrUnknown configErrorClass = iota
	configErrTransient
	configErrPermanent
)

func classifyConfigError(ie wire.InboundError) configErrorClass {
	tag := strings.ToLower(strings.TrimSpace(ie.Tag))
	low := strings.ToLower(strings.TrimSpace(ie.Error))
	if tag == "applied.json" || tag == "persist" || strings.Contains(low, "persist applied.json") {
		return configErrTransient
	}
	if strings.Contains(low, "address already in use") ||
		strings.Contains(low, "bind:") ||
		strings.Contains(low, "too many open files") ||
		strings.Contains(low, "resource temporarily unavailable") ||
		strings.Contains(low, "cannot assign requested address") ||
		strings.Contains(low, "timeout") ||
		strings.Contains(low, "deadline exceeded") ||
		strings.Contains(low, "temporary") ||
		strings.Contains(low, "busy") ||
		strings.Contains(low, "try again") ||
		strings.Contains(low, "context canceled") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "no space left") ||
		strings.Contains(low, "read-only file system") {
		return configErrTransient
	}
	if strings.Contains(low, "unsupported protocol") ||
		strings.Contains(low, "unknown protocol") ||
		strings.Contains(low, "invalid port") ||
		strings.Contains(low, "invalid uuid") ||
		strings.Contains(low, "invalid certificate") ||
		strings.Contains(low, "invalid private key") ||
		strings.Contains(low, "invalid settings") ||
		strings.Contains(low, "invalid json") ||
		strings.Contains(low, "missing certificate") ||
		strings.Contains(low, "missing key") ||
		strings.Contains(low, "duplicate tag") ||
		strings.Contains(low, "cert needs reentry") ||
		strings.Contains(low, "tls: failed to find any pem data") ||
		strings.Contains(low, "x509:") {
		return configErrPermanent
	}
	return configErrUnknown
}

// isPermanentConfigErrors 判断 Agent 上报的配置应用错误是否全为确定性/永久配置错误（R2-20）。
// 只要存在任意临时错误或未知分类错误，均保守返回 false 以允许有界退避自愈重试。
func isPermanentConfigErrors(errs []wire.InboundError) bool {
	if len(errs) == 0 {
		return false
	}
	for _, ie := range errs {
		if classifyConfigError(ie) != configErrPermanent {
			return false
		}
	}
	return true
}

// WithConfigSelfHealInterval 配置在线节点配置自愈巡检周期（主要用于单测注入短周期）。
func WithConfigSelfHealInterval(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.configSelfHealInterval = d
		}
	}
}

// WithConfigSelfHealStale 配置判定「超过多久未下发即自愈」的阈值（主要用于单测注入短阈值）。
func WithConfigSelfHealStale(d time.Duration) Option {
	return func(h *Hub) {
		if d > 0 {
			h.configSelfHealStale = d
		}
	}
}

func (h *Hub) getNodeConfigSync(nodeID int64) *nodeConfigSync {
	h.cfgSyncMu.Lock()
	defer h.cfgSyncMu.Unlock()
	if h.cfgSyncs == nil {
		h.cfgSyncs = make(map[int64]*nodeConfigSync)
	}
	ns := h.cfgSyncs[nodeID]
	if ns == nil {
		ns = &nodeConfigSync{}
		h.cfgSyncs[nodeID] = ns
	}
	return ns
}

func (h *Hub) deleteNodeConfigSync(nodeID int64) {
	h.cfgSyncMu.Lock()
	delete(h.cfgSyncs, nodeID)
	h.cfgSyncMu.Unlock()
}

func (h *Hub) clearNodeConfigSyncs() {
	h.cfgSyncMu.Lock()
	clear(h.cfgSyncs)
	h.cfgSyncMu.Unlock()
}

// pushInitialConfig 在节点建立会话时通过按节点锁串行下发初始配置，与并发 NotifyConfigChanged 严格保序。
// 返回 (sendErr)：仅在发送入队失败时返回非 nil（构建失败会记录日志并交由自愈巡检补发）。
func (h *Hub) pushInitialConfig(ctx context.Context, nodeID int64, sess *session) error {
	ns := h.getNodeConfigSync(nodeID)
	ns.mu.Lock()
	defer ns.mu.Unlock()

	res, err := configbuild.BuildForNodeDetailed(ctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		h.log.Error("build initial config failed", "node_id", nodeID, "err", err)
		ns.recordFailure(h.now())
		return nil
	}
	h.recordBuildSkipped(ctx, nodeID, res.Skipped)
	if err := sess.sendMessage(wire.TypeConfigApply, "", res.Config); err != nil {
		h.log.Warn("send initial config failed", "node_id", nodeID, "err", err)
		ns.recordFailure(h.now())
		return err
	}
	h.recordNodeIssuedScope(nodeID, res.Config)
	ns.recordSuccess(h.now())
	return nil
}

// NotifyConfigChanged 按节点串行构建并下发最新配置；并发多次通知自动合并为一次，不堆积协程。
func (h *Hub) NotifyConfigChanged(nodeID int64) {
	h.mu.RLock()
	hasSess := h.sessions[nodeID] != nil
	closed := h.closed
	h.mu.RUnlock()
	if !hasSess || closed {
		return
	}

	ns := h.getNodeConfigSync(nodeID)
	ns.coalesceMu.Lock()
	if ns.running {
		ns.dirty = true
		ns.coalesceMu.Unlock()
		return
	}
	ns.running = true
	ns.dirty = false
	ns.coalesceMu.Unlock()

	cleaned := false
	defer func() {
		if !cleaned {
			ns.coalesceMu.Lock()
			ns.running = false
			ns.coalesceMu.Unlock()
		}
	}()

	for {
		_ = h.pushConfigOnce(h.baseCtx, nodeID, ns)

		ns.coalesceMu.Lock()
		if !ns.dirty {
			ns.running = false
			cleaned = true
			ns.coalesceMu.Unlock()
			return
		}
		ns.dirty = false
		ns.coalesceMu.Unlock()
	}
}

func (h *Hub) pushConfigOnce(parentCtx context.Context, nodeID int64, ns *nodeConfigSync) error {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	h.mu.RLock()
	sess := h.sessions[nodeID]
	closed := h.closed
	h.mu.RUnlock()
	if sess == nil || closed {
		return nil
	}

	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()

	res, err := configbuild.BuildForNodeDetailed(ctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		fc := ns.recordFailure(h.now())
		if fc == 1 || fc%10 == 0 {
			h.log.Warn("notify config changed: build failed", "node_id", nodeID, "fail_count", fc, "err", err)
		}
		return err
	}
	h.recordBuildSkipped(ctx, nodeID, res.Skipped)
	if err := sess.sendMessage(wire.TypeConfigApply, "", res.Config); err != nil {
		fc := ns.recordFailure(h.now())
		if fc == 1 || fc%10 == 0 {
			h.log.Warn("notify config changed: send failed", "node_id", nodeID, "fail_count", fc, "err", err)
		}
		return err
	}
	h.recordNodeIssuedScope(nodeID, res.Config)
	ns.recordSuccess(h.now())
	return nil
}

// recordBuildSkipped 记录因确定性证书错误被跳过下发的入站：
// - 独立保存在 nodeState.buildErrors（仅在 Status() 合并展示，不修改 st.configResult，避免影响自愈对 applied revision 的判断）；
// - 同一 (tag, err) 在 10 分钟去重窗口内只打 1 次 Error 日志和写 1 条 inbound.cert_skipped 事件，其余降级为 Debug 日志。
func (h *Hub) recordBuildSkipped(ctx context.Context, nodeID int64, skipped []configbuild.SkippedInbound) {
	now := h.now()
	var toEmit []configbuild.SkippedInbound
	var suppressed []configbuild.SkippedInbound

	h.mu.Lock()
	st := h.states[nodeID]
	if st == nil {
		st = &nodeState{}
		h.states[nodeID] = st
	}
	if len(skipped) == 0 {
		st.buildErrors = nil
		st.certSkipNotified = nil
	} else {
		errs := make([]wire.InboundError, 0, len(skipped))
		activeKeys := make(map[string]bool, len(skipped))
		if st.certSkipNotified == nil {
			st.certSkipNotified = make(map[string]time.Time, len(skipped))
		}
		for _, sk := range skipped {
			errs = append(errs, wire.InboundError{
				Tag:   sk.Tag,
				Error: "证书解析失败，已跳过下发：" + sk.Error,
			})
			key := sk.Tag + "|" + sk.Error
			activeKeys[key] = true
			if last, ok := st.certSkipNotified[key]; !ok || now.Sub(last) >= certSkipEventDedupWindow {
				st.certSkipNotified[key] = now
				toEmit = append(toEmit, sk)
			} else {
				suppressed = append(suppressed, sk)
			}
		}
		for k := range st.certSkipNotified {
			if !activeKeys[k] {
				delete(st.certSkipNotified, k)
			}
		}
		st.buildErrors = errs
	}
	h.mu.Unlock()

	for _, sk := range toEmit {
		h.log.Error("inbound skipped due to cert resolution error",
			"node_id", nodeID, "inbound_id", sk.InboundID, "tag", sk.Tag, "err", sk.Error)
		if err := h.store.CreateEvent(ctx, store.EventInboundCertSkipped, 0, 0, nodeID, map[string]any{
			"inbound_id": sk.InboundID,
			"tag":        sk.Tag,
			"error":      sk.Error,
		}); err != nil {
			h.log.Warn("create inbound.cert_skipped event failed", "node_id", nodeID, "tag", sk.Tag, "err", err)
		}
	}
	for _, sk := range suppressed {
		h.log.Debug("inbound still skipped due to cert resolution error (deduplicated)",
			"node_id", nodeID, "inbound_id", sk.InboundID, "tag", sk.Tag, "err", sk.Error)
	}
}

func (ns *nodeConfigSync) recordSuccess(now time.Time) {
	ns.coalesceMu.Lock()
	ns.lastSentAt = now
	// FA-A-M01：仅清零构建/发送退避，不得覆盖 Agent 临时应用错误的指数退避计数。
	ns.sendFailCount = 0
	ns.sendNextRetry = time.Time{}
	ns.coalesceMu.Unlock()
}

func (ns *nodeConfigSync) recordFailure(now time.Time) int {
	ns.coalesceMu.Lock()
	defer ns.coalesceMu.Unlock()
	ns.sendFailCount++
	backoff := 30 * time.Second
	for i := 1; i < ns.sendFailCount && backoff < defaultConfigSelfHealMaxBack; i++ {
		backoff *= 2
		if backoff > defaultConfigSelfHealMaxBack {
			backoff = defaultConfigSelfHealMaxBack
		}
	}
	ns.sendNextRetry = now.Add(backoff)
	return ns.sendFailCount
}

func (h *Hub) startConfigSelfHealLoop() {
	if h.store == nil {
		return
	}
	interval := h.configSelfHealInterval
	if interval <= 0 {
		interval = defaultConfigSelfHealInterval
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
				safego.Run(h.log, "hub.config_self_heal", func() {
					done := watchdog.Begin("config_reconcile")
					defer done(nil)
					h.runConfigSelfHealPass(h.baseCtx)
				})
			}
		}
	}()
}

// runConfigSelfHealPass 检查所有在线节点的配置 revision 是否与数据库一致；不一致且超过阈值未下发时补发。
func (h *Hub) runConfigSelfHealPass(ctx context.Context) {
	if h.store == nil {
		return
	}
	now := h.now()
	staleDur := h.configSelfHealStale
	if staleDur <= 0 {
		staleDur = defaultConfigSelfHealStale
	}

	type candidate struct {
		nodeID    int64
		hasHB     bool
		hbRev     int64
		hasCR     bool
		crRev     int64
		crOK      bool
		crPerm    bool
		connected time.Time
	}

	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	cands := make([]candidate, 0, len(h.sessions))
	for nid, sess := range h.sessions {
		if !sess.isOnline(now, h.onlineTimeout) {
			continue
		}
		c := candidate{nodeID: nid, connected: sess.connectedAt}
		if st := h.states[nid]; st != nil {
			if st.heartbeat != nil {
				c.hasHB = true
				c.hbRev = st.heartbeat.Revision
			}
			if st.configResult != nil {
				c.hasCR = true
				c.crRev = st.configResult.Revision
				c.crOK = st.configResult.OK
				if !st.configResult.OK {
					c.crPerm = isPermanentConfigErrors(st.configResult.Errors)
				}
			}
		}
		cands = append(cands, c)
	}
	h.mu.RUnlock()

	for _, c := range cands {
		if ctx.Err() != nil {
			return
		}
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		node, err := h.store.GetNode(qctx, c.nodeID)
		cancel()
		if err != nil {
			continue
		}
		ns := h.getNodeConfigSync(c.nodeID)
		// M20：仅当该版本已成功应用（crOK）或确认为永久配置错误时跳过自愈；
		// 临时错误（如端口占用）按有界退避继续自愈重试。
		if c.hasCR && c.crRev == node.Revision && (c.crOK || c.crPerm || ns.isPermanentlyFailed(node.Revision)) {
			continue
		}
		// 心跳已上报且已应用 revision 与数据库一致（含恢复旧备份后 dbRev 变小的场景，!= 都会触发自愈）
		if c.hasHB && c.hbRev == node.Revision {
			continue
		}

		ns.coalesceMu.Lock()
		lastSent := ns.lastSentAt
		nextRetry := ns.nextRetry
		if ns.sendNextRetry.After(nextRetry) {
			nextRetry = ns.sendNextRetry
		}
		running := ns.running
		ns.coalesceMu.Unlock()

		if running {
			continue
		}
		if !nextRetry.IsZero() && now.Before(nextRetry) {
			continue
		}
		if !lastSent.IsZero() && now.Sub(lastSent) < staleDur {
			continue
		}
		if lastSent.IsZero() && !c.connected.IsZero() && now.Sub(c.connected) < staleDur {
			continue
		}

		h.NotifyConfigChanged(c.nodeID)
	}
}
