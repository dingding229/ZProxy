package hub

import (
	"context"
	"sync"
	"time"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const (
	defaultConfigSelfHealInterval = 30 * time.Second
	defaultConfigSelfHealStale    = 30 * time.Second
	defaultConfigSelfHealMaxBack  = 5 * time.Minute
)

type nodeConfigSync struct {
	mu         sync.Mutex // 按节点串行化「读库构建 + 入队」，绝不在持有 h.mu 时获取
	coalesceMu sync.Mutex // 保护以下合并与退避状态
	running    bool
	dirty      bool
	lastSentAt time.Time
	failCount  int
	nextRetry  time.Time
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

	cfgApply, err := configbuild.BuildForNodeWithOptions(ctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		h.log.Error("build initial config failed", "node_id", nodeID, "err", err)
		ns.recordFailure(h.now())
		return nil
	}
	if err := sess.sendMessage(wire.TypeConfigApply, "", cfgApply); err != nil {
		h.log.Warn("send initial config failed", "node_id", nodeID, "err", err)
		ns.recordFailure(h.now())
		return err
	}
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

	cfgApply, err := configbuild.BuildForNodeWithOptions(ctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		fc := ns.recordFailure(h.now())
		if fc == 1 || fc%10 == 0 {
			h.log.Warn("notify config changed: build failed", "node_id", nodeID, "fail_count", fc, "err", err)
		}
		return err
	}
	if err := sess.sendMessage(wire.TypeConfigApply, "", cfgApply); err != nil {
		fc := ns.recordFailure(h.now())
		if fc == 1 || fc%10 == 0 {
			h.log.Warn("notify config changed: send failed", "node_id", nodeID, "fail_count", fc, "err", err)
		}
		return err
	}
	ns.recordSuccess(h.now())
	return nil
}

func (ns *nodeConfigSync) recordSuccess(now time.Time) {
	ns.coalesceMu.Lock()
	ns.lastSentAt = now
	ns.failCount = 0
	ns.nextRetry = time.Time{}
	ns.coalesceMu.Unlock()
}

func (ns *nodeConfigSync) recordFailure(now time.Time) int {
	ns.coalesceMu.Lock()
	defer ns.coalesceMu.Unlock()
	ns.failCount++
	backoff := 30 * time.Second
	for i := 1; i < ns.failCount && backoff < defaultConfigSelfHealMaxBack; i++ {
		backoff *= 2
		if backoff > defaultConfigSelfHealMaxBack {
			backoff = defaultConfigSelfHealMaxBack
		}
	}
	ns.nextRetry = now.Add(backoff)
	return ns.failCount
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
		// 节点应用失败但 revision 已与数据库一致时不重发（避免死循环轰炸）
		if c.hasCR && c.crRev == node.Revision {
			continue
		}
		// 心跳已上报且 revision 一致（含恢复旧备份后 dbRev 变小的场景，!= 都会触发自愈）
		if c.hasHB && c.hbRev == node.Revision {
			continue
		}

		ns := h.getNodeConfigSync(c.nodeID)
		ns.coalesceMu.Lock()
		lastSent := ns.lastSentAt
		nextRetry := ns.nextRetry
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
