package nft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/wire"
)

// PortGuardTableName 是节点端口防护专用的独立 nftables 表名，只挂 input（priority filter - 5，policy accept）。
const PortGuardTableName = "zproxy_portguard"

// DefaultPortGuardLease 是 inet zproxy_portguard 的 lease 集合默认超时（15 分钟）。
const DefaultPortGuardLease = 15 * time.Minute

const maxPortGuardDropsPerReport = 100

// PortGuardCIDRRule 描述带来源 CIDR 限制的自定义放行端口规则。
type PortGuardCIDRRule struct {
	Proto string // tcp | udp
	Port  int
	End   int
	V4    []netip.Prefix
	V6    []netip.Prefix
}

// PortGuardSpec 描述下发到 inet zproxy_portguard 的放行端口集合。
type PortGuardSpec struct {
	Enabled    bool
	AllowTCP   []int
	AllowUDP   []int
	CustomCIDR []PortGuardCIDRRule
}

type portGuardDropKey struct {
	proto string
	port  int
	ip    string
}

// PortGuardManager 管理独立表 inet zproxy_portguard 的原子更新、租约续租、丢弃统计采集与升级交接（PORTGUARD1）。
type PortGuardManager struct {
	runner Runner
	log    *slog.Logger
	nowFn  func() time.Time

	mu        sync.Mutex
	state     ipBlockTableState
	available bool
	checked   bool
	lastErr   string
	leaseSec  int64
	prevDrops map[portGuardDropKey]uint64
}

// NewPortGuardManager 使用系统 nft 构造 PortGuardManager。
func NewPortGuardManager(log *slog.Logger) *PortGuardManager {
	return NewPortGuardManagerWithRunner(&execRunner{}, log)
}

// NewPortGuardManagerWithRunner 使用自定义 Runner 构造 PortGuardManager（供单测使用）。
func NewPortGuardManagerWithRunner(runner Runner, log *slog.Logger) *PortGuardManager {
	if log == nil {
		log = slog.Default()
	}
	return &PortGuardManager{
		runner:    runner,
		log:       log.With("component", "nft-portguard"),
		nowFn:     time.Now,
		state:     tableStateUnknown,
		leaseSec:  int64(DefaultPortGuardLease / time.Second),
		prevDrops: make(map[portGuardDropKey]uint64),
	}
}

// SetLeaseDuration 设置 lease 集合超时时长（最小 1 秒，供测试缩短租约）。
func (m *PortGuardManager) SetLeaseDuration(d time.Duration) {
	if m == nil {
		return
	}
	sec := int64(d / time.Second)
	if sec < 1 {
		sec = 1
	}
	m.mu.Lock()
	m.leaseSec = sec
	m.mu.Unlock()
}

// Active 返回 inet zproxy_portguard 当前是否已在内核生效。
func (m *PortGuardManager) Active() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state == tableStateActive && m.available
}

// TableExists 探测内核中当前是否存在 inet zproxy_portguard 表（B-04：启动保守对账）。
// 若无 nft 二进制或无权限，返回 (false, err)；若表不存在，返回 (false, nil)；若表存在，返回 (true, nil)。
func (m *PortGuardManager) TableExists(ctx context.Context) (bool, error) {
	if m == nil || m.runner == nil {
		return false, ErrUnavailable
	}
	_, err := m.runner.Run(ctx, "", "list", "table", "inet", PortGuardTableName)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission) {
		return false, err
	}
	return false, nil
}

// DeletePortGuardTable 幂等删除内核中的 inet zproxy_portguard 表（供 -portguard-off / -check-rollback 等独立入口调用）。
func DeletePortGuardTable(ctx context.Context) error {
	r := &execRunner{}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", PortGuardTableName, PortGuardTableName)
	_, err := r.Run(ctx, script, "-f", "-")
	return err
}

// Detach 在零停机升级切换时调用：保留内核表由新进程接管，不删表且后续 Sync/RenewLease/Close 不再触碰表。
func (m *PortGuardManager) Detach() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.state = tableStateDetached
	m.mu.Unlock()
}

// Reattach 在零停机升级切换失败恢复时调用：状态回到 unknown，下次 Sync 重新接管或幂等清理。
func (m *PortGuardManager) Reattach() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.state == tableStateDetached {
		m.state = tableStateUnknown
	}
	m.mu.Unlock()
}

// ForceDelete 直接幂等删除 inet zproxy_portguard 表（用于降级、出错 fail-open、-portguard-off）。
func (m *PortGuardManager) ForceDelete(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == tableStateDetached {
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", PortGuardTableName, PortGuardTableName)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission) {
			m.state = tableStateClean
		}
		return err
	}
	m.state = tableStateClean
	m.prevDrops = make(map[portGuardDropKey]uint64)
	return nil
}

// Close 在 Agent 正常停止时删除 inet zproxy_portguard 表并标记终态，防止晚到的异步 Sync 重建表。
func (m *PortGuardManager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive {
		m.state = tableStateDetached
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", PortGuardTableName, PortGuardTableName)
	var err error
	if _, rerr := m.runner.Run(ctx, script, "-f", "-"); rerr != nil {
		err = rerr
	}
	m.state = tableStateDetached
	m.prevDrops = make(map[portGuardDropKey]uint64)
	return err
}

// RenewLease 在单个原子 nft 事务里刷新 lease 集合（tcp/udp 超时），不触碰放行集合与丢弃统计。
func (m *PortGuardManager) RenewLease(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive {
		return nil
	}
	t := PortGuardTableName
	script := fmt.Sprintf(
		"flush set inet %s lease\nadd element inet %s lease { tcp timeout %ds, udp timeout %ds }\n",
		t, t, m.leaseSec, m.leaseSec,
	)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		m.lastErr = err.Error()
		return err
	}
	m.lastErr = ""
	return nil
}

// Sync 原子同步 inet zproxy_portguard：
// - Enabled=false 时幂等删表；
// - 表已激活时用单个事务刷新 allow_tcp / allow_udp / input 链与 lease，保留 drops_v4 / drops_v6 统计且零空窗；
// - 首次开启或增量失败时用单个事务全量建表。
func (m *PortGuardManager) Sync(ctx context.Context, spec PortGuardSpec) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state == tableStateDetached {
		return nil
	}

	if !spec.Enabled {
		if m.state == tableStateActive || m.state == tableStateUnknown {
			wasUnknown := m.state == tableStateUnknown
			script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", PortGuardTableName, PortGuardTableName)
			if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
				m.checked = true
				m.available = false
				m.lastErr = err.Error()
				if wasUnknown && (errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission)) {
					m.state = tableStateClean
				}
				return err
			}
			m.checked = true
			m.available = true
			m.lastErr = ""
			m.state = tableStateClean
		}
		m.prevDrops = make(map[portGuardDropKey]uint64)
		return nil
	}

	tcpClean := dedupSortedPorts(spec.AllowTCP)
	udpClean := dedupSortedPorts(spec.AllowUDP)

	if m.state == tableStateActive {
		script := buildPortGuardUpdateScript(tcpClean, udpClean, spec.CustomCIDR, m.leaseSec)
		if _, err := m.runner.Run(ctx, script, "-f", "-"); err == nil {
			m.checked = true
			m.available = true
			m.lastErr = ""
			return nil
		}
		// 增量更新失败（如外部删表），退回全量建表
	}

	script := buildPortGuardFullScript(tcpClean, udpClean, spec.CustomCIDR, m.leaseSec)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		m.checked = true
		m.available = false
		m.lastErr = err.Error()
		return err
	}

	m.checked = true
	m.available = true
	m.lastErr = ""
	m.state = tableStateActive
	m.prevDrops = make(map[portGuardDropKey]uint64)
	return nil
}

// ReadDrops 读取 drops_v4 / drops_v6 动态集合中的丢弃计数增量（最多 100 条，按 Count 降序）。
func (m *PortGuardManager) ReadDrops(ctx context.Context) []wire.PortGuardDrop {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive || !m.available {
		return nil
	}
	now := m.nowFn().Unix()
	var out []wire.PortGuardDrop
	seen := make(map[portGuardDropKey]struct{})

	collect := func(setName string) bool {
		raw, err := m.runner.Run(ctx, "", "-j", "list", "set", "inet", PortGuardTableName, setName)
		if err != nil {
			return false
		}
		entries := parsePortGuardDropSet(raw)
		if entries == nil {
			return false
		}
		for k, pkts := range entries {
			seen[k] = struct{}{}
			prev := m.prevDrops[k]
			var delta uint64
			if pkts >= prev {
				delta = pkts - prev
			} else {
				delta = pkts
			}
			m.prevDrops[k] = pkts
			if delta > 0 {
				out = append(out, wire.PortGuardDrop{
					Proto: k.proto,
					Port:  k.port,
					IP:    k.ip,
					Count: int64(delta),
					Time:  now,
				})
			}
		}
		return true
	}
	v4OK := collect("drops_v4")
	v6OK := collect("drops_v6")

	// 仅对采集成功的 IP 族清理过期旧键，避免单次超时/解析失败误清基线导致重复累加
	for k := range m.prevDrops {
		if _, ok := seen[k]; ok {
			continue
		}
		isV6 := strings.Contains(k.ip, ":")
		if (isV6 && v6OK) || (!isV6 && v4OK) {
			delete(m.prevDrops, k)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > maxPortGuardDropsPerReport {
		out = out[:maxPortGuardDropsPerReport]
	}
	return out
}

func buildPortGuardFullScript(tcpPorts, udpPorts []int, customCIDR []PortGuardCIDRRule, leaseSec int64) string {
	t := PortGuardTableName
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", t)
	fmt.Fprintf(&b, "delete table inet %s\n", t)
	fmt.Fprintf(&b, "add table inet %s\n", t)
	fmt.Fprintf(&b, "add set inet %s lease { type inet_proto; flags timeout; }\n", t)
	fmt.Fprintf(&b, "add element inet %s lease { tcp timeout %ds, udp timeout %ds }\n", t, leaseSec, leaseSec)
	fmt.Fprintf(&b, "add set inet %s allow_tcp { type inet_service; flags interval; auto-merge; }\n", t)
	if len(tcpPorts) > 0 {
		fmt.Fprintf(&b, "add element inet %s allow_tcp { %s }\n", t, joinPorts(tcpPorts))
	}
	fmt.Fprintf(&b, "add set inet %s allow_udp { type inet_service; flags interval; auto-merge; }\n", t)
	if len(udpPorts) > 0 {
		fmt.Fprintf(&b, "add element inet %s allow_udp { %s }\n", t, joinPorts(udpPorts))
	}
	fmt.Fprintf(&b, "add set inet %s drops_v4 { type inet_proto . inet_service . ipv4_addr; flags dynamic,timeout; timeout 1h; size 4096; }\n", t)
	fmt.Fprintf(&b, "add set inet %s drops_v6 { type inet_proto . inet_service . ipv6_addr; flags dynamic,timeout; timeout 1h; size 4096; }\n", t)
	fmt.Fprintf(&b, "add chain inet %s input { type filter hook input priority filter - 5; policy accept; }\n", t)
	writePortGuardInputRules(&b, t, customCIDR)
	return b.String()
}

func buildPortGuardUpdateScript(tcpPorts, udpPorts []int, customCIDR []PortGuardCIDRRule, leaseSec int64) string {
	t := PortGuardTableName
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s lease\n", t)
	fmt.Fprintf(&b, "add element inet %s lease { tcp timeout %ds, udp timeout %ds }\n", t, leaseSec, leaseSec)
	fmt.Fprintf(&b, "flush set inet %s allow_tcp\n", t)
	if len(tcpPorts) > 0 {
		fmt.Fprintf(&b, "add element inet %s allow_tcp { %s }\n", t, joinPorts(tcpPorts))
	}
	fmt.Fprintf(&b, "flush set inet %s allow_udp\n", t)
	if len(udpPorts) > 0 {
		fmt.Fprintf(&b, "add element inet %s allow_udp { %s }\n", t, joinPorts(udpPorts))
	}
	fmt.Fprintf(&b, "flush chain inet %s input\n", t)
	writePortGuardInputRules(&b, t, customCIDR)
	return b.String()
}

func writePortGuardInputRules(b *strings.Builder, t string, customCIDR []PortGuardCIDRRule) {
	// 1. 租约集合无有效成员 → accept（崩溃/未续租 15 分钟自动失效；同时放行 GRE/ESP 等非 TCP/UDP 协议）
	fmt.Fprintf(b, "add rule inet %s input meta l4proto != @lease accept\n", t)
	// 2. 回环与 Docker 网桥接口 → accept（拆成单条规则，兼容 nft 0.9.x 对通配匿名集合的限制）
	fmt.Fprintf(b, "add rule inet %s input iifname \"lo\" accept\n", t)
	fmt.Fprintf(b, "add rule inet %s input iifname \"docker0\" accept\n", t)
	fmt.Fprintf(b, "add rule inet %s input iifname \"br-*\" accept\n", t)
	fmt.Fprintf(b, "add rule inet %s input iifname \"veth*\" accept\n", t)
	// 3. 已建立连接、ICMP/ICMPv6、DHCPv4/v6 回包 → accept
	fmt.Fprintf(b, "add rule inet %s input ct state established,related accept\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta l4proto { icmp, icmpv6 } accept\n", t)
	fmt.Fprintf(b, "add rule inet %s input udp dport { 68, 546 } accept\n", t)
	// 4. SSH、ZProxy、无来源限制的自定义端口 → accept
	fmt.Fprintf(b, "add rule inet %s input tcp dport @allow_tcp accept\n", t)
	fmt.Fprintf(b, "add rule inet %s input udp dport @allow_udp accept\n", t)
	// 4b. 带来源 CIDR 限制的自定义端口 → accept
	for _, r := range customCIDR {
		if r.Port < 1 || r.Port > 65535 {
			continue
		}
		portExpr := strconv.Itoa(r.Port)
		if r.End > r.Port && r.End <= 65535 {
			portExpr = fmt.Sprintf("%d-%d", r.Port, r.End)
		}
		proto := "tcp"
		if r.Proto == "udp" {
			proto = "udp"
		}
		if len(r.V4) > 0 {
			if v4 := disjointPrefixes(r.V4); len(v4) > 0 {
				fmt.Fprintf(b, "add rule inet %s input ip saddr { %s } %s dport %s accept\n", t, joinPrefixes(v4), proto, portExpr)
			}
		}
		if len(r.V6) > 0 {
			if v6 := disjointPrefixes(r.V6); len(v6) > 0 {
				fmt.Fprintf(b, "add rule inet %s input ip6 saddr { %s } %s dport %s accept\n", t, joinPrefixes(v6), proto, portExpr)
			}
		}
	}
	// 5. 只丢弃 TCP 纯 SYN 与 UDP ct state new；update 与 drop 分两条规则，确保动态集合满 4096 时仍照常丢弃
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv4 tcp flags & (fin|syn|rst|ack) == syn update @drops_v4 { meta l4proto . tcp dport . ip saddr counter }\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv4 tcp flags & (fin|syn|rst|ack) == syn drop\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv6 tcp flags & (fin|syn|rst|ack) == syn update @drops_v6 { meta l4proto . tcp dport . ip6 saddr counter }\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv6 tcp flags & (fin|syn|rst|ack) == syn drop\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv4 ct state new meta l4proto udp update @drops_v4 { meta l4proto . udp dport . ip saddr counter }\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv4 ct state new meta l4proto udp drop\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv6 ct state new meta l4proto udp update @drops_v6 { meta l4proto . udp dport . ip6 saddr counter }\n", t)
	fmt.Fprintf(b, "add rule inet %s input meta nfproto ipv6 ct state new meta l4proto udp drop\n", t)
}

func parsePortGuardDropSet(raw []byte) map[portGuardDropKey]uint64 {
	var doc struct {
		NFTables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	out := make(map[portGuardDropKey]uint64)
	for _, item := range doc.NFTables {
		if item.Set == nil {
			continue
		}
		for _, elemRaw := range item.Set.Elem {
			var wrapper struct {
				Elem *struct {
					Val struct {
						Concat []json.RawMessage `json:"concat"`
					} `json:"val"`
					Counter *struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if err := json.Unmarshal(elemRaw, &wrapper); err != nil || wrapper.Elem == nil || wrapper.Elem.Counter == nil {
				continue
			}
			if len(wrapper.Elem.Val.Concat) != 3 {
				continue
			}
			proto, ok := parseProtoField(wrapper.Elem.Val.Concat[0])
			if !ok {
				continue
			}
			var port int
			if err := json.Unmarshal(wrapper.Elem.Val.Concat[1], &port); err != nil || port <= 0 {
				continue
			}
			var ipStr string
			if err := json.Unmarshal(wrapper.Elem.Val.Concat[2], &ipStr); err != nil || ipStr == "" {
				continue
			}
			k := portGuardDropKey{proto: proto, port: port, ip: ipStr}
			out[k] = wrapper.Elem.Counter.Packets
		}
	}
	return out
}

func parseProtoField(raw json.RawMessage) (string, bool) {
	var num int
	if err := json.Unmarshal(raw, &num); err == nil {
		switch num {
		case 6:
			return "tcp", true
		case 17:
			return "udp", true
		}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(s) {
		case "tcp":
			return "tcp", true
		case "udp":
			return "udp", true
		}
	}
	return "", false
}

// disjointPrefixes 去除被更宽前缀覆盖的子前缀与重复项，避免 nftables 匿名集合报 conflicting intervals。
func disjointPrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) <= 1 {
		return in
	}
	cp := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			cp = append(cp, p.Masked())
		}
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Bits() != cp[j].Bits() {
			return cp[i].Bits() < cp[j].Bits()
		}
		return cp[i].Addr().Less(cp[j].Addr())
	})
	out := make([]netip.Prefix, 0, len(cp))
	for _, p := range cp {
		covered := false
		for _, kept := range out {
			if kept.Bits() <= p.Bits() && kept.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}
