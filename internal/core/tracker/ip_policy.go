package tracker

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"zproxy/internal/wire"
)

type userIPPolicy struct {
	maxOnlineIPs int
	action       string
	allowed      map[string]bool
	blocked      map[string]time.Time // ip -> expiresAt (zero = until next policy removes it)
}

// IPPolicyTable 维护主控下发的每用户在线 IP 允许/拒绝策略（V9B）。
// 当主控不可达时调用 Clear() 清空策略（fail-open），不误伤正常连接。
type IPPolicyTable struct {
	mu    sync.RWMutex
	users map[int64]*userIPPolicy
	nowFn func() time.Time
}

func NewIPPolicyTable() *IPPolicyTable {
	return &IPPolicyTable{
		users: make(map[int64]*userIPPolicy),
		nowFn: time.Now,
	}
}

func normalizePolicyIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// Apply 用主控下发的最新全量策略替换当前策略（保留尚未过期的本地手动踢出条目）。
func (p *IPPolicyTable) Apply(pol wire.OnlineIPPolicy) {
	now := p.nowFn()
	p.mu.Lock()
	defer p.mu.Unlock()

	next := make(map[int64]*userIPPolicy, len(pol.Users))
	for _, u := range pol.Users {
		up := &userIPPolicy{
			maxOnlineIPs: u.MaxOnlineIPs,
			action:       u.Action,
			allowed:      make(map[string]bool, len(u.AllowedIPs)),
			blocked:      make(map[string]time.Time, len(u.BlockedIPs)),
		}
		for _, ip := range u.AllowedIPs {
			if n := normalizePolicyIP(ip); n != "" {
				up.allowed[n] = true
			}
		}
		for _, ip := range u.BlockedIPs {
			if n := normalizePolicyIP(ip); n != "" {
				up.blocked[n] = time.Time{} // 由主控控制生命周期
			}
		}
		next[u.UserID] = up
	}

	// 保留本地尚未过期的手动 Kick 临时封禁
	for uid, old := range p.users {
		for ip, exp := range old.blocked {
			if !exp.IsZero() && now.Before(exp) {
				dst := next[uid]
				if dst == nil {
					dst = &userIPPolicy{
						allowed: make(map[string]bool),
						blocked: make(map[string]time.Time),
					}
					next[uid] = dst
				}
				if _, exists := dst.blocked[ip]; !exists {
					dst.blocked[ip] = exp
				}
			}
		}
	}
	p.users = next
}

// Kick 将 (userID, ip) 加入临时拒绝列表（默认 10 分钟）。
func (p *IPPolicyTable) Kick(userID int64, ip string, duration time.Duration) {
	norm := normalizePolicyIP(ip)
	if userID <= 0 || norm == "" {
		return
	}
	if duration <= 0 {
		duration = 10 * time.Minute
	}
	exp := p.nowFn().Add(duration)
	p.mu.Lock()
	defer p.mu.Unlock()
	up := p.users[userID]
	if up == nil {
		up = &userIPPolicy{
			allowed: make(map[string]bool),
			blocked: make(map[string]time.Time),
		}
		p.users[userID] = up
	}
	up.blocked[norm] = exp
}

// Clear 在主控断连时清空全部限制策略（fail-open）。
func (p *IPPolicyTable) Clear() {
	p.mu.Lock()
	p.users = make(map[int64]*userIPPolicy)
	p.mu.Unlock()
}

// Allow 判断来自 sourceIP 的新连接是否允许接入；返回 false 表示应拒绝。
func (p *IPPolicyTable) Allow(userID int64, sourceIP string) bool {
	if p == nil || userID <= 0 || sourceIP == "" {
		return true
	}
	norm := normalizePolicyIP(sourceIP)
	if norm == "" {
		return true
	}
	now := p.nowFn()
	p.mu.RLock()
	up := p.users[userID]
	if up == nil {
		p.mu.RUnlock()
		return true
	}
	if exp, blocked := up.blocked[norm]; blocked {
		if exp.IsZero() || now.Before(exp) {
			p.mu.RUnlock()
			return false
		}
	}
	if up.action == wire.OnlineIPActionReject && up.maxOnlineIPs > 0 && len(up.allowed) >= up.maxOnlineIPs {
		ok := up.allowed[norm]
		p.mu.RUnlock()
		return ok
	}
	p.mu.RUnlock()
	return true
}
