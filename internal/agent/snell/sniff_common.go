package snell

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

const (
	// snellSniffBypassMark 是 Agent 转发 Snell 透明流量时打在出站 socket 上的 fwmark，
	// nftables 规则对携带该标记的流量直接 return，杜绝转发环路。
	snellSniffBypassMark = 0x5a500001
	// snellSniffTProxyMark 是 UDP TPROXY 策略路由使用的 fwmark。
	snellSniffTProxyMark = 0x5a500002
	// snellSniffTProxyTable 是 UDP TPROXY 使用的独立策略路由表编号。
	snellSniffTProxyTable = 158

	// snellSniffTCPTimeout 与自研内核 internal/core/router/tcp.go 默认首包嗅探超时保持一致。
	snellSniffTCPTimeout = 150 * time.Millisecond

	snellSniffUDPIdleTimeout = 60 * time.Second
	snellSniffUDPBlockedTTL  = 10 * time.Second
	snellSniffUDPMaxSessions = 4096
)

// isSnellServerFirstPort 与 internal/core/router/tcp.go 的 isServerFirstPort 保持一致：
// SSH / SMTP / IMAP / POP3 / MySQL / PostgreSQL / Redis 等服务端先发 banner 的端口跳过首包等待。
func isSnellServerFirstPort(port uint16) bool {
	switch port {
	case 21, 22, 25, 110, 143, 587, 3306, 5432, 6379:
		return true
	default:
		return false
	}
}

// isSnellSniffGloballyEnabled 判断下发的 AccessRulesApply 是否开启 Snell 协议识别（默认开启）。
func isSnellSniffGloballyEnabled(apply wire.AccessRulesApply) bool {
	if apply.SnellSniffEnabled != nil {
		return *apply.SnellSniffEnabled
	}
	return true
}

// userNeedsProtocolSniff 仅当全局开关开启且该用户存在至少一条生效的 protocol 类规则时返回 true，
// 避免对不需要协议识别的用户引入额外的用户态转发开销。
func userNeedsProtocolSniff(apply wire.AccessRulesApply, userID int64) bool {
	if !isSnellSniffGloballyEnabled(apply) {
		return false
	}
	for _, r := range apply.Rules {
		if r.MatchType == wire.AccessRuleMatchProtocol && ruleAppliesToUser(r, userID) {
			return true
		}
	}
	return false
}

// isSnellAntiLoopDest 判定解析出的原目标是否为非法/本机/环回目标，防止透明重定向产生自环。
func isSnellAntiLoopDest(dst netip.AddrPort, localPorts ...uint16) bool {
	if !dst.IsValid() || dst.Port() == 0 {
		return true
	}
	addr := dst.Addr().Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, lp := range localPorts {
		if lp > 0 && dst.Port() == lp && addr.IsPrivate() {
			// 允许普通私网测试目标（如 e2e 容器），仅在精确命中本机地址时由 nft fib daddr type local 豁免
			_ = lp
		}
	}
	return false
}

// parseOriginalDstV4 解析 Linux SO_ORIGINAL_DST 返回的 16 字节 struct sockaddr_in。
func parseOriginalDstV4(raw []byte) (netip.AddrPort, error) {
	if len(raw) < 8 {
		return netip.AddrPort{}, fmt.Errorf("short sockaddr_in: %d bytes", len(raw))
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	addr := netip.AddrFrom4([4]byte{raw[4], raw[5], raw[6], raw[7]})
	if port == 0 || !addr.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("invalid ipv4 original dst %s:%d", addr, port)
	}
	return netip.AddrPortFrom(addr, port), nil
}

// parseOriginalDstV6 解析 Linux IP6T_SO_ORIGINAL_DST 返回的 28 字节 struct sockaddr_in6。
func parseOriginalDstV6(raw []byte) (netip.AddrPort, error) {
	if len(raw) < 24 {
		return netip.AddrPort{}, fmt.Errorf("short sockaddr_in6: %d bytes", len(raw))
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	var ip [16]byte
	copy(ip[:], raw[8:24])
	addr := netip.AddrFrom16(ip).Unmap()
	if port == 0 || !addr.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("invalid ipv6 original dst %s:%d", addr, port)
	}
	return netip.AddrPortFrom(addr, port), nil
}

type snellSniffDecision struct {
	Blocked  bool
	Rule     wire.AccessRuleSpec
	Hit      bool
	DestText string
	DestIP   string
	Protocol string
}

// evalSnellSniffRules 结合 DNS 缓存域名、嗅探域名与嗅探协议评估用户生效的访问控制规则。
func evalSnellSniffRules(
	ar *router.CompiledAccessRules,
	userID int64,
	origDst netip.AddrPort,
	cachedDomain string,
	sniffedProto string,
	sniffedDomain string,
) snellSniffDecision {
	ipStr := origDst.Addr().Unmap().String()
	dom := sniffedDomain
	if dom == "" {
		dom = cachedDomain
	}
	destText := net.JoinHostPort(ipStr, strconv.Itoa(int(origDst.Port())))
	if dom != "" {
		destText = net.JoinHostPort(dom, strconv.Itoa(int(origDst.Port())))
	}
	dec := snellSniffDecision{
		DestText: destText,
		DestIP:   ipStr,
		Protocol: sniffedProto,
	}
	if ar == nil {
		return dec
	}
	rule, hit := ar.Match(userID, dom, ipStr, origDst.Port(), sniffedProto)
	if !hit && cachedDomain != "" && cachedDomain != dom {
		rule, hit = ar.Match(userID, cachedDomain, ipStr, origDst.Port(), sniffedProto)
	}
	if !hit {
		return dec
	}
	dec.Hit = true
	dec.Rule = rule
	dec.Blocked = rule.Action == wire.AccessRuleActionBlock
	return dec
}

// ---------- UDP 透明会话表（并发安全，支持空闲超时与拦截短缓存） ----------

type snellUDPKey struct {
	Src netip.AddrPort
	Dst netip.AddrPort
}

type snellUDPSession struct {
	key        snellUDPKey
	blocked    bool
	blockUntil int64 // unix nano
	lastActive atomic.Int64
	upBytes    atomic.Uint64
	downBytes  atomic.Uint64
	startTime  time.Time
	binding    auditUserBinding
	destText   string
	destIP     string
	proto      string
	ruleID     int64
	ruleAction string

	upstream  *net.UDPConn
	replyConn *net.UDPConn
	closeOnce sync.Once
}

func (s *snellUDPSession) touch(now time.Time) {
	s.lastActive.Store(now.UnixNano())
}

func (s *snellUDPSession) Close() {
	s.closeOnce.Do(func() {
		if s.upstream != nil {
			_ = s.upstream.Close()
		}
		if s.replyConn != nil {
			_ = s.replyConn.Close()
		}
	})
}

type snellUDPSessionTable struct {
	mu          sync.RWMutex
	sessions    map[snellUDPKey]*snellUDPSession
	maxSessions int
	idleTimeout time.Duration
	onEvict     func(*snellUDPSession)
}

func newSnellUDPSessionTable(maxSessions int, idleTimeout time.Duration, onEvict func(*snellUDPSession)) *snellUDPSessionTable {
	if maxSessions <= 0 {
		maxSessions = snellSniffUDPMaxSessions
	}
	if idleTimeout <= 0 {
		idleTimeout = snellSniffUDPIdleTimeout
	}
	return &snellUDPSessionTable{
		sessions:    make(map[snellUDPKey]*snellUDPSession),
		maxSessions: maxSessions,
		idleTimeout: idleTimeout,
		onEvict:     onEvict,
	}
}

func (t *snellUDPSessionTable) Get(key snellUDPKey, now time.Time) (*snellUDPSession, bool) {
	t.mu.RLock()
	sess, ok := t.sessions[key]
	t.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if sess.blocked && now.UnixNano() > sess.blockUntil {
		t.Delete(key)
		return nil, false
	}
	if !sess.blocked {
		sess.touch(now)
	}
	return sess, true
}

func (t *snellUDPSessionTable) Put(key snellUDPKey, sess *snellUDPSession, now time.Time) (*snellUDPSession, bool) {
	t.mu.Lock()
	if existing, ok := t.sessions[key]; ok {
		if !existing.blocked || now.UnixNano() <= existing.blockUntil {
			if !existing.blocked {
				existing.touch(now)
			}
			t.mu.Unlock()
			return existing, false
		}
		delete(t.sessions, key)
	}
	var evicted *snellUDPSession
	if len(t.sessions) >= t.maxSessions {
		var oldestKey snellUDPKey
		var oldestTS int64 = 1<<63 - 1
		found := false
		for k, s := range t.sessions {
			ts := s.lastActive.Load()
			if !found || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
				found = true
			}
		}
		if found {
			evicted = t.sessions[oldestKey]
			delete(t.sessions, oldestKey)
		}
	}
	sess.touch(now)
	t.sessions[key] = sess
	t.mu.Unlock()

	if evicted != nil {
		evicted.Close()
		if t.onEvict != nil && !evicted.blocked {
			t.onEvict(evicted)
		}
	}
	return sess, true
}

func (t *snellUDPSessionTable) Delete(key snellUDPKey) *snellUDPSession {
	t.mu.Lock()
	sess := t.sessions[key]
	if sess != nil {
		delete(t.sessions, key)
	}
	t.mu.Unlock()
	if sess != nil {
		sess.Close()
		if t.onEvict != nil && !sess.blocked {
			t.onEvict(sess)
		}
	}
	return sess
}

func (t *snellUDPSessionTable) ReapExpired(now time.Time) int {
	nowNano := now.UnixNano()
	idleCutoff := now.Add(-t.idleTimeout).UnixNano()

	var expired []*snellUDPSession
	t.mu.Lock()
	for k, s := range t.sessions {
		if s.blocked {
			if nowNano > s.blockUntil {
				delete(t.sessions, k)
				expired = append(expired, s)
			}
			continue
		}
		if s.lastActive.Load() < idleCutoff {
			delete(t.sessions, k)
			expired = append(expired, s)
		}
	}
	t.mu.Unlock()

	for _, s := range expired {
		s.Close()
		if t.onEvict != nil && !s.blocked {
			t.onEvict(s)
		}
	}
	return len(expired)
}

func (t *snellUDPSessionTable) CloseAll() {
	t.mu.Lock()
	all := make([]*snellUDPSession, 0, len(t.sessions))
	for k, s := range t.sessions {
		all = append(all, s)
		delete(t.sessions, k)
	}
	t.mu.Unlock()
	for _, s := range all {
		s.Close()
	}
}

func (t *snellUDPSessionTable) Len() int {
	t.mu.RLock()
	n := len(t.sessions)
	t.mu.RUnlock()
	return n
}

type auditNFTSniffConfig struct {
	TCPPort   int
	UDPV4Port int
	UDPV6Port int
}
