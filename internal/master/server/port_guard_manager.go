package server

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	defaultPortGuardConfirmSec = 120
	minPortGuardConfirmSec     = 5
	maxPortGuardConfirmSec     = 600
	portGuardConfirmWaitMax    = 10 * time.Second
	portGuardApplyWaitMax      = 1500 * time.Millisecond
	portGuardScanTimeout       = 15 * time.Second
)

func resolvePortGuardConfirmSec() int {
	if raw := strings.TrimSpace(os.Getenv("ZPROXY_PORTGUARD_CONFIRM_SEC")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec >= minPortGuardConfirmSec && sec <= maxPortGuardConfirmSec {
			return sec
		}
	}
	return defaultPortGuardConfirmSec
}

type portGuardLiveStatus struct {
	State          string
	Reason         string
	Revision       int64
	ActiveRevision int64
	DeadlineAt     int64
	SSHPorts       []int
	Allowed        []wire.PortGuardAllowed
	ReportedAt     int64
}

type portGuardConfirmWaiter struct {
	revision int64
	ch       chan portGuardConfirmOutcome
}

type portGuardApplyWaiter struct {
	revision int64
	ch       chan struct{}
}

type portGuardConfirmOutcome struct {
	state  string
	reason string
}

type portGuardManager struct {
	store *store.Store
	hub   *hub.Hub
	log   *slog.Logger
	now   func() time.Time

	nodeLocksMu sync.Mutex
	nodeLocks   map[int64]*sync.Mutex

	mu                sync.RWMutex
	live              map[int64]*portGuardLiveStatus
	lastScan          map[int64]*wire.PortGuardScanResp
	needReconnectSync map[int64]bool
	waiters           map[int64][]*portGuardConfirmWaiter
	applyWaiters      map[int64][]*portGuardApplyWaiter

	confirmTimeout   time.Duration // 允许测试缩短 confirm 等待超时
	applyWaitTimeout time.Duration // PUT 开启后短暂等待 Agent 首报（识别纯放宽直接 active 或 error）
}

func newPortGuardManager(st *store.Store, h *hub.Hub, log *slog.Logger, nowFn func() time.Time) *portGuardManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &portGuardManager{
		store:             st,
		hub:               h,
		log:               log,
		now:               nowFn,
		nodeLocks:         make(map[int64]*sync.Mutex),
		live:              make(map[int64]*portGuardLiveStatus),
		lastScan:          make(map[int64]*wire.PortGuardScanResp),
		needReconnectSync: make(map[int64]bool),
		waiters:           make(map[int64][]*portGuardConfirmWaiter),
		applyWaiters:      make(map[int64][]*portGuardApplyWaiter),
		confirmTimeout:    portGuardConfirmWaitMax,
		applyWaitTimeout:  portGuardApplyWaitMax,
	}
}

func (m *portGuardManager) confirmSec() int {
	return resolvePortGuardConfirmSec()
}

func (m *portGuardManager) nodeLock(nodeID int64) *sync.Mutex {
	m.nodeLocksMu.Lock()
	mu, ok := m.nodeLocks[nodeID]
	if !ok {
		mu = &sync.Mutex{}
		m.nodeLocks[nodeID] = mu
	}
	m.nodeLocksMu.Unlock()
	return mu
}

// OnNodeOnline 标记该节点刚刚上线，待收到 Agent 连接后首次 port_guard.report 时再决定是否下发，
// 避免在恢复旧备份后抢先下发较小 revision 造成误收紧。
func (m *portGuardManager) OnNodeOnline(_ context.Context, nodeID int64) {
	if m == nil || nodeID <= 0 {
		return
	}
	m.mu.Lock()
	m.needReconnectSync[nodeID] = true
	m.mu.Unlock()
}

// OnDatabaseRestored 在数据库恢复后清空内存态缓存，等待各节点重连上报。
func (m *portGuardManager) OnDatabaseRestored(_ context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	clear(m.live)
	clear(m.needReconnectSync)
	m.mu.Unlock()
}

// LiveState 返回节点的实时状态（无内存态时返回空字符串，由调用方回退到 DB last_state）。
func (m *portGuardManager) LiveState(nodeID int64) string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	st := m.live[nodeID]
	m.mu.RUnlock()
	if st == nil {
		return ""
	}
	if st.State == store.PortGuardStatePending && st.DeadlineAt > 0 && m.now().Unix() >= st.DeadlineAt {
		return store.PortGuardStateReverted
	}
	return st.State
}

func (m *portGuardManager) getLiveCopy(nodeID int64) *portGuardLiveStatus {
	m.mu.RLock()
	st := m.live[nodeID]
	if st == nil {
		m.mu.RUnlock()
		return nil
	}
	cp := *st
	cp.SSHPorts = append([]int(nil), st.SSHPorts...)
	cp.Allowed = append([]wire.PortGuardAllowed(nil), st.Allowed...)
	m.mu.RUnlock()
	return &cp
}

func (m *portGuardManager) CacheScanResult(nodeID int64, resp wire.PortGuardScanResp) {
	if nodeID <= 0 {
		return
	}
	cp := resp
	cp.SSHPorts = append([]int(nil), resp.SSHPorts...)
	cp.Listeners = append([]wire.PortGuardListener(nil), resp.Listeners...)
	m.mu.Lock()
	m.lastScan[nodeID] = &cp
	m.mu.Unlock()
}

// KnownHostListeningPorts 返回主控已知的该节点非 ZProxy 本机监听端口（来自已缓存的端口防护扫描结果与已保存端口防护配置）；
// 纯只读，绝不触发实时扫描。
func (m *portGuardManager) KnownHostListeningPorts(ctx context.Context, nodeID int64) []store.HostPortOccupancy {
	var out []store.HostPortOccupancy
	m.mu.RLock()
	if scan, ok := m.lastScan[nodeID]; ok && scan != nil {
		for _, p := range scan.SSHPorts {
			if p > 0 {
				out = append(out, store.HostPortOccupancy{Proto: "tcp", Port: p})
			}
		}
		for _, l := range scan.Listeners {
			if l.Port <= 0 || strings.EqualFold(l.Kind, "zproxy") {
				continue
			}
			out = append(out, store.HostPortOccupancy{Proto: l.Proto, Port: l.Port})
		}
	}
	if live, ok := m.live[nodeID]; ok && live != nil {
		for _, p := range live.SSHPorts {
			if p > 0 {
				out = append(out, store.HostPortOccupancy{Proto: "tcp", Port: p})
			}
		}
	}
	m.mu.RUnlock()

	if m.store != nil {
		if rec, exists, err := m.store.GetNodePortGuard(ctx, nodeID); err == nil && exists {
			for _, p := range rec.Config.SSHPorts {
				if p > 0 {
					out = append(out, store.HostPortOccupancy{Proto: "tcp", Port: p})
				}
			}
			for _, p := range rec.Config.Ports {
				if p.Port > 0 {
					out = append(out, store.HostPortOccupancy{Proto: p.Proto, Port: p.Port})
				}
			}
		}
	}
	return out
}

func (m *portGuardManager) nextRevisionLocked(rec store.NodePortGuard, nodeID int64) int64 {
	rev := rec.Revision
	m.mu.RLock()
	if st := m.live[nodeID]; st != nil && st.Revision > rev {
		rev = st.Revision
	}
	m.mu.RUnlock()
	if rev < 0 {
		rev = 0
	}
	return rev + 1
}

// HandleReport 处理 Agent 上报的 port_guard.report：更新状态机、持久化丢弃统计、触发告警与唤醒 confirm 等待者。
func (m *portGuardManager) HandleReport(ctx context.Context, nodeID int64, nodeName string, rep wire.PortGuardReport) {
	if m == nil || m.store == nil || nodeID <= 0 {
		return
	}
	mu := m.nodeLock(nodeID)
	mu.Lock()
	defer mu.Unlock()

	nowUnix := m.now().Unix()
	state := normalizePortGuardState(rep.State)
	reason := truncateRunes(rep.Reason, 300)

	// 1. 持久化丢弃统计增量（短超时、失败降级，不影响状态机处理）
	if len(rep.Drops) > 0 {
		dropCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if err := m.store.AddPortGuardDropsBatch(dropCtx, nodeID, rep.Drops); err != nil {
			m.log.Warn("add port_guard drops failed (degraded)", "node_id", nodeID, "err", err)
		}
		cancel()
	}

	rec, exists, err := m.store.GetNodePortGuard(ctx, nodeID)
	if err != nil {
		m.log.Warn("load node_port_guard on report failed", "node_id", nodeID, "err", err)
		return
	}
	prevState := rec.LastState

	m.mu.Lock()
	isReconnect := m.needReconnectSync[nodeID]
	delete(m.needReconnectSync, nodeID)
	m.mu.Unlock()

	// 2. 旧版本上报保护：
	//    rep.Revision < rec.Revision 时：
	//    - off_local 属于节点本机急救关闭，不受版本号拦截；
	//    - 非重连（在途旧上报）：只记丢弃统计（已在上面完成），不改状态与配置，直接返回；
	//    - 重连后的首次上报（isReconnect）：说明草稿 apply 未送达 → 若有未确认草稿则作废并恢复为已确认配置。
	if rep.Revision < rec.Revision && state != store.PortGuardStateOffLocal {
		if !isReconnect {
			return
		}
		if rec.Revision > rec.ConfirmedRevision {
			rec.Config = rec.ConfirmedConfig
			rec.Enabled = rec.ConfirmedConfig.Enabled
			if rep.Revision > rec.ConfirmedRevision {
				rec.Revision = rep.Revision
			} else {
				rec.Revision = rec.ConfirmedRevision
			}
			m.notifyConfirmWaiters(nodeID, rep.Revision, store.PortGuardStateReverted, "服务器重连后未应用待确认变更，草稿已作废")
		}
	}

	var deadlineAt int64
	if state == store.PortGuardStatePending && rep.DeadlineIn > 0 {
		deadlineAt = nowUnix + int64(rep.DeadlineIn)
	}
	sshCopy := append([]int(nil), rep.SSHPorts...)
	if sshCopy == nil {
		sshCopy = []int{}
	}
	allowedCopy := append([]wire.PortGuardAllowed(nil), rep.Allowed...)
	if allowedCopy == nil {
		allowedCopy = []wire.PortGuardAllowed{}
	}
	m.mu.Lock()
	m.live[nodeID] = &portGuardLiveStatus{
		State:          state,
		Reason:         reason,
		Revision:       rep.Revision,
		ActiveRevision: rep.ActiveRevision,
		DeadlineAt:     deadlineAt,
		SSHPorts:       sshCopy,
		Allowed:        allowedCopy,
		ReportedAt:     nowUnix,
	}
	m.mu.Unlock()

	// 3. 恢复旧备份检测：Agent 上报的 revision 大于主控记录的 revision
	//    主控把自己的 revision 提到其上，绝不自动重新收紧，并给出明确提示。
	if rep.Revision > rec.Revision {
		rec.Revision = rep.Revision
		rec.LastState = state
		if state != store.PortGuardStateActive {
			rec.Enabled = false
			rec.Config.Enabled = false
			rec.ConfirmedRevision = 0
			rec.ConfirmedConfig.Enabled = false
			if reason == "" {
				reason = "主控记录落后于服务器（可能恢复了旧备份），请重新开启端口防护"
			}
			rec.LastReason = reason
		} else {
			// Agent 已处于 active 且版本更大：主控配置与节点实际不一致，必须明确提示
			if reason == "" {
				reason = "服务器实际生效的规则比主控记录新，请重新编辑保存"
			}
			rec.LastReason = reason
		}
		m.mu.Lock()
		if st := m.live[nodeID]; st != nil && st.Reason == "" {
			st.Reason = reason
		}
		m.mu.Unlock()
		rec.UpdatedAt = nowUnix
		if err := m.store.SaveNodePortGuard(ctx, rec); err != nil {
			m.log.Warn("save node_port_guard after revision bump failed", "node_id", nodeID, "err", err)
		}
		m.notifyConfirmWaiters(nodeID, rep.Revision, state, reason)
		m.notifyApplyWaiters(nodeID, rep.Revision)
		m.maybeEmitAlert(ctx, nodeID, nodeName, prevState, state, reason, rep.Revision)
		return
	}

	// 4. 常规状态机处理
	needSave := exists || state != store.PortGuardStateOff || rep.Revision > 0
	switch state {
	case store.PortGuardStateActive:
		// 只有收到 Agent 上报 state=active 且 revision 相符才记 confirmed
		if rep.Revision > 0 && rep.Revision == rec.Revision && rec.Config.Enabled {
			rec.ConfirmedRevision = rep.Revision
			rec.ConfirmedConfig = rec.Config
			rec.Enabled = rec.Config.Enabled
		}
		rec.LastState = store.PortGuardStateActive
		rec.LastReason = reason

	case store.PortGuardStatePending:
		rec.LastState = store.PortGuardStatePending
		rec.LastReason = reason

	case store.PortGuardStateReverted:
		// pending 超时或回退：草稿作废，恢复为上一份已确认配置
		rec.Config = rec.ConfirmedConfig
		rec.Enabled = rec.ConfirmedConfig.Enabled
		rec.LastState = store.PortGuardStateReverted
		if reason == "" {
			reason = "确认超时，已自动恢复"
		}
		rec.LastReason = reason

	case store.PortGuardStateOffLocal:
		// 节点本机执行了 -portguard-off：关闭且不自动重新收紧，必须由管理员发更大 revision 开启
		rec.Enabled = false
		rec.Config.Enabled = false
		rec.ConfirmedRevision = 0
		rec.ConfirmedConfig.Enabled = false
		rec.LastState = store.PortGuardStateOffLocal
		if reason == "" {
			reason = "已在服务器本机通过急救命令关闭"
		}
		rec.LastReason = reason

	case store.PortGuardStateOff:
		if !rec.Config.Enabled && rep.Revision == rec.Revision && rec.Revision > 0 {
			rec.ConfirmedRevision = rec.Revision
			rec.ConfirmedConfig = rec.Config
			rec.Enabled = false
		}
		rec.LastState = store.PortGuardStateOff
		rec.LastReason = reason

	case store.PortGuardStateError:
		// Agent 报 error 后清空已确认生效标记，重连时不自动补发 confirmed，等管理员重新开启
		rec.Enabled = false
		rec.Config.Enabled = false
		rec.ConfirmedRevision = 0
		rec.ConfirmedConfig.Enabled = false
		rec.LastState = store.PortGuardStateError
		rec.LastReason = reason
	}

	if needSave {
		rec.UpdatedAt = nowUnix
		if err := m.store.SaveNodePortGuard(ctx, rec); err != nil {
			m.log.Warn("save node_port_guard on report failed", "node_id", nodeID, "err", err)
		}
	}

	// 5. 唤醒等待 confirm / apply 的调用方 + 必要时发告警
	m.notifyConfirmWaiters(nodeID, rep.Revision, state, rec.LastReason)
	m.notifyApplyWaiters(nodeID, rep.Revision)
	m.maybeEmitAlert(ctx, nodeID, nodeName, prevState, state, rec.LastReason, rep.Revision)

	// 6. 连接/状态同步策略：
	//    - off_local / error：绝不自动补发，等管理员显式操作
	//    - 未确认草稿（rec.Revision > rec.ConfirmedRevision）：绝不自动重发
	//    - 主控期望关闭但 Agent 仍在拦截 → 重连时补发关闭
	//    - 主控期望开启且 Agent 未生效或版本落后 → 补发 confirmed=true
	hasUnconfirmedDraft := rec.Revision > rec.ConfirmedRevision
	if hasUnconfirmedDraft || state == store.PortGuardStateOffLocal || state == store.PortGuardStateError {
		return
	}

	agentEnforcing := state == store.PortGuardStateActive ||
		state == store.PortGuardStatePending ||
		(state == store.PortGuardStateReverted && rep.ActiveRevision > 0)

	if !rec.ConfirmedConfig.Enabled {
		if isReconnect && agentEnforcing {
			closeRev := rec.Revision
			if closeRev <= rep.Revision {
				closeRev = rep.Revision + 1
				rec.Revision = closeRev
				rec.ConfirmedRevision = closeRev
				rec.UpdatedAt = nowUnix
				if err := m.store.SaveNodePortGuard(ctx, rec); err != nil {
					m.log.Warn("save node_port_guard on reconnect close sync failed", "node_id", nodeID, "err", err)
				}
			}
			apply := wire.PortGuardApply{
				Revision:  closeRev,
				Enabled:   false,
				Confirmed: true,
				Ports:     []wire.PortGuardPort{},
				SSHPorts:  []int{},
			}
			if err := m.hub.Send(nodeID, wire.TypePortGuardApply, apply); err != nil {
				m.log.Warn("resend port_guard close on reconnect failed", "node_id", nodeID, "err", err)
			}
		}
		return
	}

	needSyncConfirmed := (isReconnect || state == store.PortGuardStateOff) &&
		rec.ConfirmedRevision > 0 &&
		!(state == store.PortGuardStateActive && rep.ActiveRevision == rec.ConfirmedRevision)
	if needSyncConfirmed {
		apply := wire.PortGuardApply{
			Revision:  rec.ConfirmedRevision,
			Enabled:   true,
			Confirmed: true,
			Ports:     rec.ConfirmedConfig.Ports,
			SSHPorts:  rec.ConfirmedConfig.SSHPorts,
		}
		if err := m.hub.Send(nodeID, wire.TypePortGuardApply, apply); err != nil {
			m.log.Warn("resend confirmed port_guard on reconnect failed", "node_id", nodeID, "err", err)
		}
	}
}

func (m *portGuardManager) registerApplyWaiter(nodeID, revision int64) *portGuardApplyWaiter {
	w := &portGuardApplyWaiter{
		revision: revision,
		ch:       make(chan struct{}, 1),
	}
	m.mu.Lock()
	m.applyWaiters[nodeID] = append(m.applyWaiters[nodeID], w)
	m.mu.Unlock()
	return w
}

func (m *portGuardManager) unregisterApplyWaiter(nodeID int64, target *portGuardApplyWaiter) {
	m.mu.Lock()
	list := m.applyWaiters[nodeID]
	for i, w := range list {
		if w == target {
			m.applyWaiters[nodeID] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(m.applyWaiters[nodeID]) == 0 {
		delete(m.applyWaiters, nodeID)
	}
	m.mu.Unlock()
}

func (m *portGuardManager) notifyApplyWaiters(nodeID, revision int64) {
	if revision <= 0 {
		return
	}
	m.mu.Lock()
	list := m.applyWaiters[nodeID]
	var remaining []*portGuardApplyWaiter
	for _, w := range list {
		if w.revision == revision {
			select {
			case w.ch <- struct{}{}:
			default:
			}
		} else {
			remaining = append(remaining, w)
		}
	}
	if len(remaining) == 0 {
		delete(m.applyWaiters, nodeID)
	} else {
		m.applyWaiters[nodeID] = remaining
	}
	m.mu.Unlock()
}

func (m *portGuardManager) registerConfirmWaiter(nodeID, revision int64) *portGuardConfirmWaiter {
	w := &portGuardConfirmWaiter{
		revision: revision,
		ch:       make(chan portGuardConfirmOutcome, 1),
	}
	m.mu.Lock()
	m.waiters[nodeID] = append(m.waiters[nodeID], w)
	m.mu.Unlock()
	return w
}

func (m *portGuardManager) unregisterConfirmWaiter(nodeID int64, target *portGuardConfirmWaiter) {
	m.mu.Lock()
	list := m.waiters[nodeID]
	for i, w := range list {
		if w == target {
			m.waiters[nodeID] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(m.waiters[nodeID]) == 0 {
		delete(m.waiters, nodeID)
	}
	m.mu.Unlock()
}

func (m *portGuardManager) notifyConfirmWaiters(nodeID, revision int64, state, reason string) {
	if state != store.PortGuardStateActive &&
		state != store.PortGuardStateReverted &&
		state != store.PortGuardStateError &&
		state != store.PortGuardStateOffLocal {
		return
	}
	m.mu.Lock()
	list := m.waiters[nodeID]
	var remaining []*portGuardConfirmWaiter
	for _, w := range list {
		if w.revision == revision || state != store.PortGuardStateActive {
			select {
			case w.ch <- portGuardConfirmOutcome{state: state, reason: reason}:
			default:
			}
		} else {
			remaining = append(remaining, w)
		}
	}
	if len(remaining) == 0 {
		delete(m.waiters, nodeID)
	} else {
		m.waiters[nodeID] = remaining
	}
	m.mu.Unlock()
}

func (m *portGuardManager) maybeEmitAlert(ctx context.Context, nodeID int64, nodeName, prevState, nextState, reason string, rev int64) {
	if prevState == nextState {
		return
	}
	var label string
	sev := alerts.SeverityWarning
	switch nextState {
	case store.PortGuardStateReverted:
		label = "端口防护未及时确认，已自动恢复"
	case store.PortGuardStateError:
		label = "端口防护应用失败（已放行）"
		sev = alerts.SeverityCritical
	case store.PortGuardStateOffLocal:
		label = "端口防护已在服务器本机通过急救命令关闭"
	default:
		return
	}
	if nodeName == "" && m.store != nil {
		if n, err := m.store.GetNode(ctx, nodeID); err == nil && n.Name != "" {
			nodeName = n.Name
		}
	}
	if nodeName == "" {
		nodeName = fmt.Sprintf("#%d", nodeID)
	}
	msg := fmt.Sprintf("服务器 %s：%s", nodeName, label)
	if reason != "" {
		msg += "（" + reason + "）"
	}
	alerts.Emit(ctx, alerts.Event{
		Type:     alerts.EventPortGuardAlert,
		Severity: sev,
		Subject: alerts.Subject{
			Kind: "node",
			ID:   strconv.FormatInt(nodeID, 10),
			Name: nodeName,
		},
		Message: msg,
		Fields: map[string]string{
			"node_id":   strconv.FormatInt(nodeID, 10),
			"node_name": nodeName,
			"state":     nextState,
			"reason":    reason,
			"revision":  strconv.FormatInt(rev, 10),
		},
		DedupKey: fmt.Sprintf("port_guard:%d:%s:%d", nodeID, nextState, rev),
	})
}

func normalizePortGuardState(raw string) string {
	switch raw {
	case store.PortGuardStateOff,
		store.PortGuardStatePending,
		store.PortGuardStateActive,
		store.PortGuardStateReverted,
		store.PortGuardStateOffLocal,
		store.PortGuardStateError:
		return raw
	default:
		return store.PortGuardStateOff
	}
}
