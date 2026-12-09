package hub

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/wire"
)

const (
	defaultKickDurationSec = 600 // 10 分钟
	exceededAlertCooldown  = 5 * time.Minute
)

// UserOnlineIPEntry 描述某用户当前活跃的一个来源 IP（跨所有节点合并）。
type UserOnlineIPEntry struct {
	IP          string
	NodeIDs     []int64
	FirstSeen   int64
	LastSeen    int64
	KickedUntil int64 // >0 表示处于临时踢出封禁期
}

type trackedOnlineIP struct {
	firstSeen int64
	lastSeen  int64
	nodes     map[int64]int64 // nodeID -> lastSeen
}

// onlineIPManager 在主控侧跨节点合并每用户的活跃来源 IP，评估 V9B 限制、发告警并下发策略。
type onlineIPManager struct {
	mu           sync.Mutex
	byUser       map[int64]map[string]*trackedOnlineIP // userID -> ip -> state
	kicked       map[int64]map[string]int64            // userID -> ip -> expiresUnix
	lastAlertAt  map[int64]time.Time                   // userID -> last exceeded alert
	lastPolicy   wire.OnlineIPPolicy
}

func newOnlineIPManager() *onlineIPManager {
	return &onlineIPManager{
		byUser:      make(map[int64]map[string]*trackedOnlineIP),
		kicked:      make(map[int64]map[string]int64),
		lastAlertAt: make(map[int64]time.Time),
	}
}

func normalizeOnlineIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func (m *onlineIPManager) pruneLocked(nowUnix, windowSec int64) {
	if windowSec <= 0 {
		windowSec = 300
	}
	cutoff := nowUnix - windowSec
	for uid, ipMap := range m.byUser {
		for ip, st := range ipMap {
			for nid, seen := range st.nodes {
				if seen < cutoff {
					delete(st.nodes, nid)
				}
			}
			if st.lastSeen < cutoff || len(st.nodes) == 0 {
				delete(ipMap, ip)
			}
		}
		if len(ipMap) == 0 {
			delete(m.byUser, uid)
		}
	}
	for uid, km := range m.kicked {
		for ip, exp := range km {
			if exp <= nowUnix {
				delete(km, ip)
			}
		}
		if len(km) == 0 {
			delete(m.kicked, uid)
		}
	}
}

// RecordOnlineIPReport 合并单个节点上报的每用户活跃来源 IP，并触发策略重算与下发。
func (h *Hub) RecordOnlineIPReport(ctx context.Context, nodeID int64, rep wire.OnlineIPReport) {
	if h.onlineIP == nil {
		return
	}
	now := h.now()
	nowUnix := now.Unix()
	windowSec := int64(h.store.LoadOnlineIPWindowSec(ctx))

	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	for _, u := range rep.Users {
		if u.UserID <= 0 {
			continue
		}
		ipMap := h.onlineIP.byUser[u.UserID]
		if ipMap == nil {
			ipMap = make(map[string]*trackedOnlineIP)
			h.onlineIP.byUser[u.UserID] = ipMap
		}
		for _, rawIP := range u.IPs {
			ip := normalizeOnlineIP(rawIP)
			if ip == "" {
				continue
			}
			st := ipMap[ip]
			if st == nil {
				st = &trackedOnlineIP{
					firstSeen: nowUnix,
					lastSeen:  nowUnix,
					nodes:     map[int64]int64{nodeID: nowUnix},
				}
				ipMap[ip] = st
			} else {
				if nowUnix > st.lastSeen {
					st.lastSeen = nowUnix
				}
				st.nodes[nodeID] = nowUnix
			}
		}
	}
	h.onlineIP.mu.Unlock()

	h.ReconcileOnlineIPPolicies(ctx)
}

// ReconcileOnlineIPPolicies 重算全部用户的在线 IP 允许/封禁策略，触发超限告警，并下发给在线节点。
func (h *Hub) ReconcileOnlineIPPolicies(ctx context.Context) {
	if h.onlineIP == nil || h.store == nil {
		return
	}
	limits, err := h.store.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		h.log.Warn("load effective online ip limits failed", "err", err)
		return
	}
	now := h.now()
	nowUnix := now.Unix()
	windowSec := int64(h.store.LoadOnlineIPWindowSec(ctx))

	var pendingAlerts []alerts.Event
	var policy wire.OnlineIPPolicy

	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)

	// 收集涉及限制或踢出封禁的用户 ID
	uidSet := make(map[int64]bool)
	for uid, lim := range limits {
		if lim.MaxOnlineIPs > 0 {
			uidSet[uid] = true
		}
	}
	for uid := range h.onlineIP.kicked {
		uidSet[uid] = true
	}

	var uids []int64
	for uid := range uidSet {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })

	for _, uid := range uids {
		lim := limits[uid]
		km := h.onlineIP.kicked[uid]

		// 收集当前活跃且未被踢出的 IP，按首次出现时间升序排列（保留前 N 个）
		type ipOrder struct {
			ip        string
			firstSeen int64
		}
		var active []ipOrder
		for ip, st := range h.onlineIP.byUser[uid] {
			if km != nil && km[ip] > nowUnix {
				continue
			}
			active = append(active, ipOrder{ip: ip, firstSeen: st.firstSeen})
		}
		sort.Slice(active, func(i, j int) bool {
			if active[i].firstSeen != active[j].firstSeen {
				return active[i].firstSeen < active[j].firstSeen
			}
			return active[i].ip < active[j].ip
		})

		var allowed []string
		if lim.MaxOnlineIPs > 0 {
			if len(active) > lim.MaxOnlineIPs {
				// 触发超限告警（按用户冷却防刷屏）
				if last, ok := h.onlineIP.lastAlertAt[uid]; !ok || now.Sub(last) >= exceededAlertCooldown {
					h.onlineIP.lastAlertAt[uid] = now
					allIPs := make([]string, 0, len(active))
					for _, a := range active {
						allIPs = append(allIPs, a.ip)
					}
					pendingAlerts = append(pendingAlerts, alerts.Event{
						Type:     alerts.EventOnlineIPExceeded,
						Severity: "warning",
						Subject:  fmt.Sprintf("用户 %s 在线 IP 超限（%d/%d）", lim.UserName, len(active), lim.MaxOnlineIPs),
						Message:  fmt.Sprintf("用户 %s（ID=%d）当前活跃来源 IP 数为 %d，超过上限 %d（动作：%s）", lim.UserName, uid, len(active), lim.MaxOnlineIPs, lim.Action),
						Fields: map[string]any{
							"user_id":        uid,
							"user_name":      lim.UserName,
							"active_count":   len(active),
							"max_online_ips": lim.MaxOnlineIPs,
							"action":         lim.Action,
							"ips":            allIPs,
						},
					})
				}
				for i := 0; i < lim.MaxOnlineIPs; i++ {
					allowed = append(allowed, active[i].ip)
				}
			} else if len(active) == lim.MaxOnlineIPs {
				for _, a := range active {
					allowed = append(allowed, a.ip)
				}
			}
		}

		var blocked []string
		for ip, exp := range km {
			if exp > nowUnix {
				blocked = append(blocked, ip)
			}
		}
		sort.Strings(blocked)

		if (lim.Action == wire.OnlineIPActionReject && lim.MaxOnlineIPs > 0 && len(allowed) >= lim.MaxOnlineIPs) || len(blocked) > 0 {
			policy.Users = append(policy.Users, wire.OnlineIPUserPolicy{
				UserID:       uid,
				MaxOnlineIPs: lim.MaxOnlineIPs,
				Action:       lim.Action,
				AllowedIPs:   allowed,
				BlockedIPs:   blocked,
			})
		}
	}
	h.onlineIP.lastPolicy = policy
	h.onlineIP.mu.Unlock()

	for _, ev := range pendingAlerts {
		alerts.Emit(ctx, ev)
	}

	for _, nid := range h.OnlineNodeIDs() {
		_ = h.Send(nid, wire.TypeOnlineIPPolicy, policy)
	}
}

// PushOnlineIPPolicyToNode 在 Agent 上线时立即推送最新在线 IP 策略。
func (h *Hub) PushOnlineIPPolicyToNode(nodeID int64) {
	if h.onlineIP == nil {
		return
	}
	h.onlineIP.mu.Lock()
	pol := h.onlineIP.lastPolicy
	h.onlineIP.mu.Unlock()
	if len(pol.Users) > 0 {
		_ = h.Send(nodeID, wire.TypeOnlineIPPolicy, pol)
	}
}

// KickUserIP 立即断开指定用户来自 IP 的连接，并将其加入 10 分钟临时拒绝列表。
func (h *Hub) KickUserIP(ctx context.Context, userID int64, rawIP string, durationSec int) {
	if h.onlineIP == nil {
		return
	}
	ip := normalizeOnlineIP(rawIP)
	if userID <= 0 || ip == "" {
		return
	}
	if durationSec <= 0 {
		durationSec = defaultKickDurationSec
	}
	exp := h.now().Unix() + int64(durationSec)

	h.onlineIP.mu.Lock()
	km := h.onlineIP.kicked[userID]
	if km == nil {
		km = make(map[string]int64)
		h.onlineIP.kicked[userID] = km
	}
	km[ip] = exp
	if ipMap := h.onlineIP.byUser[userID]; ipMap != nil {
		delete(ipMap, ip)
	}
	h.onlineIP.mu.Unlock()

	kick := wire.OnlineIPKick{
		UserID:      userID,
		IP:          ip,
		DurationSec: durationSec,
	}
	for _, nid := range h.OnlineNodeIDs() {
		_ = h.Send(nid, wire.TypeOnlineIPKick, kick)
	}
	h.ReconcileOnlineIPPolicies(ctx)
}

// ListUserOnlineIPs 返回某用户当前窗口内的全部活跃来源 IP（及处于临时封禁期的 IP）。
func (h *Hub) ListUserOnlineIPs(ctx context.Context, userID int64) []UserOnlineIPEntry {
	if h.onlineIP == nil {
		return nil
	}
	nowUnix := h.now().Unix()
	windowSec := int64(h.store.LoadOnlineIPWindowSec(ctx))

	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	ipMap := h.onlineIP.byUser[userID]
	km := h.onlineIP.kicked[userID]

	seen := make(map[string]bool)
	out := make([]UserOnlineIPEntry, 0, len(ipMap)+len(km))
	for ip, st := range ipMap {
		seen[ip] = true
		nids := make([]int64, 0, len(st.nodes))
		for nid := range st.nodes {
			nids = append(nids, nid)
		}
		sort.Slice(nids, func(i, j int) bool { return nids[i] < nids[j] })
		var ku int64
		if km != nil && km[ip] > nowUnix {
			ku = km[ip]
		}
		out = append(out, UserOnlineIPEntry{
			IP:          ip,
			NodeIDs:     nids,
			FirstSeen:   st.firstSeen,
			LastSeen:    st.lastSeen,
			KickedUntil: ku,
		})
	}
	for ip, exp := range km {
		if seen[ip] || exp <= nowUnix {
			continue
		}
		out = append(out, UserOnlineIPEntry{
			IP:          ip,
			NodeIDs:     []int64{},
			KickedUntil: exp,
		})
	}
	h.onlineIP.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// HandleAccessRuleHits 处理 Agent 上报的 V9C 访问规则命中事件并触发告警。
func (h *Hub) HandleAccessRuleHits(ctx context.Context, nodeID int64, nodeName string, batch wire.AccessRuleHits) {
	for _, hit := range batch.Hits {
		alerts.Emit(ctx, alerts.Event{
			Type:     alerts.EventAccessRuleHit,
			Severity: "warning",
			Subject:  fmt.Sprintf("访问规则命中（%s）：%s", hit.Action, hit.Destination),
			Message:  fmt.Sprintf("节点 %s 用户 ID=%d 命中规则 #%d（%s，动作：%s），目标 %s", nodeName, hit.UserID, hit.RuleID, hit.RuleName, hit.Action, hit.Destination),
			Fields: map[string]any{
				"node_id":     nodeID,
				"node_name":   nodeName,
				"rule_id":     hit.RuleID,
				"rule_name":   hit.RuleName,
				"user_id":     hit.UserID,
				"inbound":     hit.Inbound,
				"destination": hit.Destination,
				"dest_ip":     hit.DestIP,
				"action":      hit.Action,
				"time":        hit.Time,
			},
		})
	}
}
