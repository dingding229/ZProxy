package hub

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"

	"github.com/coder/websocket"
)

const certSkipEventDedupWindow = 10 * time.Minute

var errConfigSendFailed = errors.New("hub: send config apply failed")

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
		if len(st.buildErrors) > 0 {
			if crCopy == nil {
				crCopy = &wire.ConfigResult{}
			}
			crCopy.OK = false
			existing := make(map[string]bool, len(crCopy.Errors))
			for _, e := range crCopy.Errors {
				existing[e.Tag] = true
			}
			for _, be := range st.buildErrors {
				if !existing[be.Tag] {
					crCopy.Errors = append(crCopy.Errors, be)
					existing[be.Tag] = true
				}
			}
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
	_ = h.buildAndSendConfig(ctx, sess, nodeID, "notify")
}

func (h *Hub) buildAndSendConfig(ctx context.Context, sess *session, nodeID int64, source string) error {
	res, err := configbuild.BuildForNodeDetailed(ctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
	if err != nil {
		h.log.Error("build config failed", "source", source, "node_id", nodeID, "err", err)
		return err
	}
	h.recordBuildSkipped(ctx, nodeID, res.Skipped)
	if err := sess.sendMessage(wire.TypeConfigApply, "", res.Config); err != nil {
		h.log.Warn("send config apply failed", "source", source, "node_id", nodeID, "err", err)
		return fmt.Errorf("%w: %v", errConfigSendFailed, err)
	}
	return nil
}

func (h *Hub) recordBuildSkipped(ctx context.Context, nodeID int64, skipped []configbuild.SkippedInbound) {
	now := h.now()
	var toEmit []configbuild.SkippedInbound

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

	for _, sk := range skipped {
		h.log.Error("inbound skipped due to cert resolution error",
			"node_id", nodeID, "inbound_id", sk.InboundID, "tag", sk.Tag, "err", sk.Error)
	}
	for _, sk := range toEmit {
		if err := h.store.CreateEvent(ctx, store.EventInboundCertSkipped, 0, 0, nodeID, map[string]any{
			"inbound_id": sk.InboundID,
			"tag":        sk.Tag,
			"error":      sk.Error,
		}); err != nil {
			h.log.Warn("create inbound.cert_skipped event failed", "node_id", nodeID, "tag", sk.Tag, "err", err)
		}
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
