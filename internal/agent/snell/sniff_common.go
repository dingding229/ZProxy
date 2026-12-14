package snell

import (
	"bufio"
	"container/list"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	// snellSniffTProxyPriority 是本实例创建的策略路由规则固定优先级，用于精确识别所有权（NS01/NT01）。
	snellSniffTProxyPriority = 15850

	// snellSniffTCPTimeout 与自研内核 internal/core/router/tcp.go 默认首包嗅探超时保持一致。
	snellSniffTCPTimeout = 150 * time.Millisecond
	// snellSniffTCPHalfCloseDrainTimeout 为半关闭后另一方向的最大排空等待（N05）。
	snellSniffTCPHalfCloseDrainTimeout = 15 * time.Second
	// snellSniffTCPShutdownDrainTimeout 为关闭/停用嗅探器时等待存量 TCP 连接自然排空的上限（N05）。
	snellSniffTCPShutdownDrainTimeout = 2 * time.Second

	snellSniffUDPIdleTimeout = 60 * time.Second
	snellSniffUDPBlockedTTL  = 10 * time.Second
	snellSniffUDPMaxSessions = 4096
	// snellSniffUDPReplyBufSize 池化 UDP 回包缓冲区大小（64 KiB，避免 >8 KiB 正常数据报被截断，并配合 MSG_TRUNC 检查，C04）。
	snellSniffUDPReplyBufSize = 65536

	tproxyOwnedMarkerFile = "snell_tproxy_owned.json"
)

var snellUDPReplyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, snellSniffUDPReplyBufSize)
		return &b
	},
}

// computeSnellUDPMaxSessions 按节点总内存分档计算 UDP 透明会话上限（N07/C04），避免低内存 OpenWrt OOM。
func computeSnellUDPMaxSessions(memTotalBytes uint64) int {
	const mib = 1024 * 1024
	switch {
	case memTotalBytes == 0:
		return 1024
	case memTotalBytes <= 128*mib:
		return 128
	case memTotalBytes <= 256*mib:
		return 256
	case memTotalBytes <= 512*mib:
		return 512
	case memTotalBytes <= 1024*mib:
		return 1024
	default:
		return snellSniffUDPMaxSessions
	}
}

// readMemTotalBytes 读取 /proc/meminfo 的 MemTotal（字节）；非 Linux 或读取失败返回 0。
func readMemTotalBytes() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				return kb * 1024
			}
		}
		break
	}
	return 0
}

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

// userNeedsProtocolSniff 仅当该用户存在至少一条生效的 protocol 类规则时返回 true，
// 避免对不需要协议识别的用户引入额外的用户态转发开销。
func userNeedsProtocolSniff(apply wire.AccessRulesApply, userID int64) bool {
	for _, r := range apply.Rules {
		if r.MatchType == wire.AccessRuleMatchProtocol && ruleAppliesToUser(r, userID) {
			return true
		}
	}
	return false
}

// isSnellAntiLoopDest 判定解析出的原目标是否为非法/本机/环回目标，防止透明重定向产生自环（NS03）。
func isSnellAntiLoopDest(dst netip.AddrPort, localAddrs map[netip.Addr]struct{}, localPorts ...uint16) bool {
	if !dst.IsValid() || dst.Port() == 0 {
		return true
	}
	addr := dst.Addr().Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	if _, isLocal := localAddrs[addr]; isLocal {
		return true
	}
	for _, lp := range localPorts {
		if lp > 0 && dst.Port() == lp && (addr.IsLoopback() || addr.IsLinkLocalUnicast()) {
			return true
		}
	}
	return false
}

// isLocalOriginAddr 校验透明监听器收到的连接来源是否属于本机（回环或本机接口地址，NS03）。
func isLocalOriginAddr(src netip.Addr, localAddrs map[netip.Addr]struct{}) bool {
	if !src.IsValid() {
		return false
	}
	addr := src.Unmap()
	if addr.IsLoopback() {
		return true
	}
	_, ok := localAddrs[addr]
	return ok
}

// collectHostLocalAddrs 收集当前主机所有网卡配置的本机 IP 地址集合（用于 NS03 防环路与来源校验）。
func collectHostLocalAddrs() map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out[addr.Unmap()] = struct{}{}
		}
	}
	return out
}

// ---------- 策略路由所有权状态与冲突检测（NS01 / N03 / NT01） ----------

type tproxyFamilyOwnership struct {
	RuleOwned  bool `json:"rule_owned"`
	RouteOwned bool `json:"route_owned"`
}

func (o tproxyFamilyOwnership) Any() bool {
	return o.RuleOwned || o.RouteOwned
}

type tproxyRouteState struct {
	V4 tproxyFamilyOwnership `json:"v4"`
	V6 tproxyFamilyOwnership `json:"v6"`
}

func (s tproxyRouteState) Any() bool {
	return s.V4.Any() || s.V6.Any()
}

// mergeTProxyRouteState 合并两份所有权状态（按地址族、按资源取并集，用于 D01 保留待清理资源）。
func mergeTProxyRouteState(a, b tproxyRouteState) tproxyRouteState {
	return tproxyRouteState{
		V4: tproxyFamilyOwnership{
			RuleOwned:  a.V4.RuleOwned || b.V4.RuleOwned,
			RouteOwned: a.V4.RouteOwned || b.V4.RouteOwned,
		},
		V6: tproxyFamilyOwnership{
			RuleOwned:  a.V6.RuleOwned || b.V6.RuleOwned,
			RouteOwned: a.V6.RouteOwned || b.V6.RouteOwned,
		},
	}
}

func tproxyOwnedMarkerPath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, tproxyOwnedMarkerFile)
}

func loadTProxyOwnedMarker(dataDir string) (tproxyRouteState, bool) {
	p := tproxyOwnedMarkerPath(dataDir)
	if p == "" {
		return tproxyRouteState{}, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return tproxyRouteState{}, false
	}
	var st tproxyRouteState
	if err := json.Unmarshal(raw, &st); err != nil {
		return tproxyRouteState{}, false
	}
	return st, true
}

func saveTProxyOwnedMarker(dataDir string, st tproxyRouteState) error {
	p := tproxyOwnedMarkerPath(dataDir)
	if p == "" {
		return nil
	}
	if !st.Any() {
		return removeTProxyOwnedMarker(dataDir)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func removeTProxyOwnedMarker(dataDir string) error {
	p := tproxyOwnedMarkerPath(dataDir)
	if p == "" {
		return nil
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// isOurTProxyRuleLine 判断 `ip rule show` 的某一行是否精确为本项目的 TPROXY 规则
// （priority=15850, fwmark=0x5a500002, lookup=158）。
func isOurTProxyRuleLine(line string) bool {
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) < 4 {
		return false
	}
	prefStr := strings.TrimSuffix(fields[0], ":")
	pref, err := strconv.Atoi(prefStr)
	if err != nil || pref != snellSniffTProxyPriority {
		return false
	}
	hasMark := false
	hasLookup := false
	for i := 1; i < len(fields)-1; i++ {
		switch fields[i] {
		case "fwmark":
			v := strings.SplitN(fields[i+1], "/", 2)[0]
			if parsed, perr := strconv.ParseUint(v, 0, 32); perr == nil && uint32(parsed) == snellSniffTProxyMark {
				hasMark = true
			}
		case "lookup", "table":
			if fields[i+1] == strconv.Itoa(snellSniffTProxyTable) {
				hasLookup = true
			}
		}
	}
	return hasMark && hasLookup
}

// inspectTProxyRulesOutput 检查 `ip rule show` 输出：
// - ownExists: 本项目的精确规则是否已存在；
// - conflict: 若发现任何非本项目的规则引用了 table 158 或 fwmark 0x5a500002，返回冲突描述（NS01）。
func inspectTProxyRulesOutput(output string) (ownExists bool, conflict string) {
	tblStr := strconv.Itoa(snellSniffTProxyTable)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if isOurTProxyRuleLine(line) {
			ownExists = true
			continue
		}
		fields := strings.Fields(strings.ToLower(line))
		for i := 0; i < len(fields)-1; i++ {
			if (fields[i] == "lookup" || fields[i] == "table") && fields[i+1] == tblStr {
				return ownExists, fmt.Sprintf("foreign ip rule uses table %s: %q", tblStr, line)
			}
			if fields[i] == "fwmark" {
				v := strings.SplitN(fields[i+1], "/", 2)[0]
				if parsed, err := strconv.ParseUint(v, 0, 32); err == nil && uint32(parsed) == snellSniffTProxyMark {
					return ownExists, fmt.Sprintf("foreign ip rule uses fwmark 0x%08x: %q", snellSniffTProxyMark, line)
				}
			}
		}
	}
	return ownExists, ""
}

// isOurTProxyRouteLine 判断 `ip route show table 158` 的某一行是否为本项目的精确路由
// （local default dev lo 或 local 0.0.0.0/0 dev lo 或 local ::/0 dev lo）。
func isOurTProxyRouteLine(line string, isV6 bool) bool {
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) < 4 {
		return false
	}
	if fields[0] != "local" {
		return false
	}
	if isV6 {
		if fields[1] != "default" && fields[1] != "::/0" {
			return false
		}
	} else {
		if fields[1] != "default" && fields[1] != "0.0.0.0/0" {
			return false
		}
	}
	hasDevLo := false
	for i := 2; i < len(fields)-1; i++ {
		if fields[i] == "dev" && fields[i+1] == "lo" {
			hasDevLo = true
			break
		}
	}
	return hasDevLo
}

// inspectTProxyRoutesOutput 检查 `ip route show table 158` 输出：
// - ownExists: 本项目的精确路由是否已存在；
// - conflict: 若表中存在任何非本项目的路由条目，返回冲突描述（NS01）。
func inspectTProxyRoutesOutput(output string, isV6 bool) (ownExists bool, conflict string) {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if isOurTProxyRouteLine(line, isV6) {
			ownExists = true
			continue
		}
		return ownExists, fmt.Sprintf("foreign route in table %d: %q", snellSniffTProxyTable, line)
	}
	return ownExists, ""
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
// NT04：与自研内核 internal/core/router/tcp.go (evalTCPAccessRules / M26) 保持完全一致的判定语义：
// 原始 DNS 域名与嗅探域名分开保留、独立检查；任一身份命中 block 均拦截。
func evalSnellSniffRules(
	ar *router.CompiledAccessRules,
	userID int64,
	origDst netip.AddrPort,
	cachedDomain string,
	sniffedProto string,
	sniffedDomain string,
) snellSniffDecision {
	ipStr := origDst.Addr().Unmap().String()
	matchDom := cachedDomain
	if matchDom == "" && sniffedDomain != "" {
		matchDom = sniffedDomain
	}
	destText := net.JoinHostPort(ipStr, strconv.Itoa(int(origDst.Port())))
	if matchDom != "" {
		destText = net.JoinHostPort(matchDom, strconv.Itoa(int(origDst.Port())))
	}
	dec := snellSniffDecision{
		DestText: destText,
		DestIP:   ipStr,
		Protocol: sniffedProto,
	}
	if ar == nil {
		return dec
	}
	rule, hit := ar.Match(userID, matchDom, ipStr, origDst.Port(), sniffedProto)
	if sniffedDomain != "" && !strings.EqualFold(sniffedDomain, matchDom) && (!hit || rule.Action != wire.AccessRuleActionBlock) {
		if sRule, sHit := ar.Match(userID, sniffedDomain, ipStr, origDst.Port(), sniffedProto); sHit {
			if !hit || sRule.Action == wire.AccessRuleActionBlock {
				rule = sRule
				hit = true
				dec.DestText = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(origDst.Port())))
			}
		}
	}
	if !hit {
		return dec
	}
	dec.Hit = true
	dec.Rule = rule
	dec.Blocked = rule.Action == wire.AccessRuleActionBlock
	return dec
}

// ---------- UDP 透明会话表（并发安全，O(1) LRU、关闭拒绝写入、条件删除、按用户撤销） ----------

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
	bindingGen uint64
	policyGen  atomic.Uint64
	attributed bool
	destText   string
	destIP     string
	proto      string
	ruleID     atomic.Int64
	ruleAction atomic.Value // string

	upstream  *net.UDPConn
	replyConn *net.UDPConn
	closeOnce sync.Once
	lruElem   *list.Element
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
	mu          sync.Mutex
	closed      bool
	sessions    map[snellUDPKey]*snellUDPSession
	lru         *list.List // front = newest, back = oldest (O(1) eviction, N07)
	maxSessions int
	idleTimeout time.Duration
	onEvict     func(*snellUDPSession)
}

func newSnellUDPSessionTable(maxSessions int, idleTimeout time.Duration, onEvict func(*snellUDPSession)) *snellUDPSessionTable {
	if maxSessions <= 0 {
		maxSessions = computeSnellUDPMaxSessions(readMemTotalBytes())
	}
	if idleTimeout <= 0 {
		idleTimeout = snellSniffUDPIdleTimeout
	}
	return &snellUDPSessionTable{
		sessions:    make(map[snellUDPKey]*snellUDPSession),
		lru:         list.New(),
		maxSessions: maxSessions,
		idleTimeout: idleTimeout,
		onEvict:     onEvict,
	}
}

// MarkClosed 将会话表标记为关闭状态，此后所有 Put 均被拒绝（N04）。
func (t *snellUDPSessionTable) MarkClosed() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
}

func (t *snellUDPSessionTable) Get(key snellUDPKey, now time.Time) (*snellUDPSession, bool) {
	t.mu.Lock()
	sess, ok := t.sessions[key]
	if !ok {
		t.mu.Unlock()
		return nil, false
	}
	if sess.blocked && now.UnixNano() > sess.blockUntil {
		delete(t.sessions, key)
		if sess.lruElem != nil {
			t.lru.Remove(sess.lruElem)
			sess.lruElem = nil
		}
		t.mu.Unlock()
		sess.Close()
		return nil, false
	}
	if !sess.blocked {
		sess.touch(now)
		if sess.lruElem != nil {
			t.lru.MoveToFront(sess.lruElem)
		}
	}
	t.mu.Unlock()
	return sess, true
}

// Put 插入新会话；若会话表已关闭，返回 (nil, false)（N04）；满表时 O(1) 淘汰最久未活跃会话（N07）。
func (t *snellUDPSessionTable) Put(key snellUDPKey, sess *snellUDPSession, now time.Time) (*snellUDPSession, bool) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, false
	}
	if existing, ok := t.sessions[key]; ok {
		if !existing.blocked || now.UnixNano() <= existing.blockUntil {
			if !existing.blocked {
				existing.touch(now)
				if existing.lruElem != nil {
					t.lru.MoveToFront(existing.lruElem)
				}
			}
			t.mu.Unlock()
			return existing, false
		}
		delete(t.sessions, key)
		if existing.lruElem != nil {
			t.lru.Remove(existing.lruElem)
			existing.lruElem = nil
		}
	}
	var evicted *snellUDPSession
	if len(t.sessions) >= t.maxSessions {
		if back := t.lru.Back(); back != nil {
			evicted = back.Value.(*snellUDPSession)
			t.lru.Remove(back)
			evicted.lruElem = nil
			delete(t.sessions, evicted.key)
		}
	}
	sess.touch(now)
	sess.lruElem = t.lru.PushFront(sess)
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
		if sess.lruElem != nil {
			t.lru.Remove(sess.lruElem)
			sess.lruElem = nil
		}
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

// DeleteIf 仅当当前槽位仍指向 target 实例时才删除并关闭，避免误删已重建的新会话（N06）。
func (t *snellUDPSessionTable) DeleteIf(key snellUDPKey, target *snellUDPSession) bool {
	if target == nil {
		return false
	}
	t.mu.Lock()
	cur := t.sessions[key]
	if cur != target {
		t.mu.Unlock()
		return false
	}
	delete(t.sessions, key)
	if cur.lruElem != nil {
		t.lru.Remove(cur.lruElem)
		cur.lruElem = nil
	}
	t.mu.Unlock()
	cur.Close()
	if t.onEvict != nil && !cur.blocked {
		t.onEvict(cur)
	}
	return true
}

// CloseUserSessions 立即关闭指定用户（或特定绑定代次之前）的全部存量 UDP 会话（NS04）。
func (t *snellUDPSessionTable) CloseUserSessions(userID int64) int {
	var removed []*snellUDPSession
	t.mu.Lock()
	for k, s := range t.sessions {
		if s.attributed && s.binding.UserID == userID {
			delete(t.sessions, k)
			if s.lruElem != nil {
				t.lru.Remove(s.lruElem)
				s.lruElem = nil
			}
			removed = append(removed, s)
		}
	}
	t.mu.Unlock()
	for _, s := range removed {
		s.Close()
		if t.onEvict != nil && !s.blocked {
			t.onEvict(s)
		}
	}
	return len(removed)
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
				if s.lruElem != nil {
					t.lru.Remove(s.lruElem)
					s.lruElem = nil
				}
				expired = append(expired, s)
			}
			continue
		}
		if s.lastActive.Load() < idleCutoff {
			delete(t.sessions, k)
			if s.lruElem != nil {
				t.lru.Remove(s.lruElem)
				s.lruElem = nil
			}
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

// CloseAll 标记关闭、释放所有存量会话，并对未完成的放行会话触发完成回调以写入访问日志（N04/NT05）。
func (t *snellUDPSessionTable) CloseAll() {
	t.mu.Lock()
	t.closed = true
	all := make([]*snellUDPSession, 0, len(t.sessions))
	for k, s := range t.sessions {
		all = append(all, s)
		delete(t.sessions, k)
		if s.lruElem != nil {
			t.lru.Remove(s.lruElem)
			s.lruElem = nil
		}
	}
	t.mu.Unlock()
	for _, s := range all {
		s.Close()
		if t.onEvict != nil && !s.blocked {
			t.onEvict(s)
		}
	}
}

func (t *snellUDPSessionTable) Len() int {
	t.mu.Lock()
	n := len(t.sessions)
	t.mu.Unlock()
	return n
}

type auditNFTSniffConfig struct {
	TCPV4Port int
	TCPV6Port int
	UDPV4Port int
	UDPV6Port int
}

func (c auditNFTSniffConfig) hasTCP() bool {
	return c.TCPV4Port > 0 || c.TCPV6Port > 0
}

func (c auditNFTSniffConfig) hasUDP() bool {
	return c.UDPV4Port > 0 || c.UDPV6Port > 0
}
