package nft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/wire"
)

// IPListTableName 是 IP 名单屏蔽专用的独立 nftables 表名，与 inet zproxy / inet zproxy_ipblock 互不干扰。
const IPListTableName = "zproxy_iplist"

// DefaultIPListLease 是 inet zproxy_iplist 的 lease 集合默认超时（15 分钟）。
const DefaultIPListLease = 15 * time.Minute

const (
	// ipListIncrementalDiffLimit：单名单单个 IP 族差异不超过该阈值时直接增删元素，避免重建整个集合。
	ipListIncrementalDiffLimit = 2000
	// ipListElemChunkSize：每条 add/delete element 语句包含的最大元素数，避免单行过长占用 nft 解析内存。
	ipListElemChunkSize = 2000
)

// IPListSyncItem 描述待同步到 inet zproxy_iplist 的单个名单及其归一化前缀集合。
type IPListSyncItem struct {
	ID      int64
	SHA256  string
	Observe bool
	V4      []netip.Prefix // 已排序且互不重叠
	V6      []netip.Prefix // 已排序且互不重叠
}

type loadedNFTList struct {
	id       int64
	sha256   string
	observe  bool
	v4Set    string
	v6Set    string
	v4       []netip.Prefix
	v6       []netip.Prefix
}

// IPListManager 管理独立表 inet zproxy_iplist 的增量/无空窗同步、lease 续租与命名计数器采集（IPLIST1）。
type IPListManager struct {
	runner Runner
	log    *slog.Logger
	nowFn  func() time.Time

	mu          sync.Mutex
	state       ipBlockTableState
	available   bool
	checked     bool
	lastErr     string
	leaseSec    int64
	loaded      map[int64]*loadedNFTList
	loadedOrder []int64
	lastTCP     []int
	lastUDP     []int
	lastAllowV4 []netip.Prefix
	lastAllowV6 []netip.Prefix
	prevConns   map[int64]uint64
	prevPackets map[int64]uint64
}

// NewIPListManager 使用系统 nft 构造 IPListManager。
func NewIPListManager(log *slog.Logger) *IPListManager {
	return NewIPListManagerWithRunner(&execRunner{}, log)
}

// NewIPListManagerWithRunner 使用自定义 Runner 构造 IPListManager（供单测使用）。
func NewIPListManagerWithRunner(runner Runner, log *slog.Logger) *IPListManager {
	if log == nil {
		log = slog.Default()
	}
	return &IPListManager{
		runner:      runner,
		log:         log.With("component", "nft-iplist"),
		nowFn:       time.Now,
		state:       tableStateUnknown,
		leaseSec:    int64(DefaultIPListLease / time.Second),
		loaded:      make(map[int64]*loadedNFTList),
		prevConns:   make(map[int64]uint64),
		prevPackets: make(map[int64]uint64),
	}
}

// SetLeaseDuration 设置 lease 集合元素的超时时长（最小 1 秒，供测试缩短租约）。
func (m *IPListManager) SetLeaseDuration(d time.Duration) {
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

// Status 返回 inet zproxy_iplist 的可用状态与最近错误。
func (m *IPListManager) Status() (checked, available bool, lastErr string) {
	if m == nil {
		return false, false, "uninitialized"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checked, m.available, m.lastErr
}

// Active 返回 inet zproxy_iplist 当前是否已在内核生效。
func (m *IPListManager) Active() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state == tableStateActive && m.available
}

// DeleteIPListTable 幂等删除内核中的 inet zproxy_iplist 表（供 -check-rollback 等独立入口在回退旧版时调用）。
func DeleteIPListTable(ctx context.Context) error {
	r := &execRunner{}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPListTableName, IPListTableName)
	_, err := r.Run(ctx, script, "-f", "-")
	return err
}

// Detach 在零停机升级切换时调用：保留内核表由新进程接管，不删除表，且后续 Sync/RenewLease/Close 不再触碰表。
func (m *IPListManager) Detach() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.state = tableStateDetached
	m.mu.Unlock()
}

// Reattach 在零停机升级切换失败恢复时调用：状态回到 unknown，下次 Sync 重新接管或幂等清理。
func (m *IPListManager) Reattach() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.state == tableStateDetached {
		m.state = tableStateUnknown
	}
	m.mu.Unlock()
}

// ForceDelete 在明确回退/降级到旧版本时直接幂等删表。
func (m *IPListManager) ForceDelete(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == tableStateClean || m.state == tableStateDetached {
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPListTableName, IPListTableName)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		return err
	}
	m.resetLoadedLocked()
	m.state = tableStateClean
	return nil
}

// Close 在 Agent 正常停止时删除 inet zproxy_iplist 表并标记终态，防止晚到的异步 Sync 重建表。
func (m *IPListManager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive {
		m.state = tableStateDetached
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPListTableName, IPListTableName)
	var err error
	if _, rerr := m.runner.Run(ctx, script, "-f", "-"); rerr != nil {
		err = rerr
	}
	m.resetLoadedLocked()
	m.state = tableStateDetached
	return err
}

func (m *IPListManager) resetLoadedLocked() {
	m.loaded = make(map[int64]*loadedNFTList)
	m.loadedOrder = nil
	m.lastTCP = nil
	m.lastUDP = nil
	m.lastAllowV4 = nil
	m.lastAllowV6 = nil
	m.prevConns = make(map[int64]uint64)
	m.prevPackets = make(map[int64]uint64)
}

// RenewLease 在单个原子 nft 事务里刷新 lease 集合（tcp/udp 15 分钟超时），不触碰任何名单集合。
func (m *IPListManager) RenewLease(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive {
		return nil
	}
	t := IPListTableName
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

// Sync 原子同步 inet zproxy_iplist：
// - 名单为空或监听端口为空时幂等删表；
// - 仅端口/Allow 变化时只更新端口/Allow 集合，不重装任何名单集合；
// - 名单内容变化且单族差异 ≤ 2000 条时原地增删元素，无空窗；
// - 差异 > 2000 条或新增名单时先预装新集合，再在单个原子事务内切换链规则并删除旧集合，未变化名单不重装。
func (m *IPListManager) Sync(
	ctx context.Context,
	tcpPorts, udpPorts []int,
	lists []IPListSyncItem,
	allowV4, allowV6 []netip.Prefix,
) ([]wire.IPListHit, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state == tableStateDetached {
		return nil, nil
	}

	tcpClean := dedupSortedPorts(tcpPorts)
	udpClean := dedupSortedPorts(udpPorts)
	allowV4Clean := dedupSortedPrefixes(allowV4)
	allowV6Clean := dedupSortedPrefixes(allowV6)

	// 过滤掉无有效前缀的名单，并按顺序整理（block 规则在链中先于 observe，内部保持下发顺序）。
	activeLists := make([]IPListSyncItem, 0, len(lists))
	for _, item := range lists {
		if item.ID <= 0 || (len(item.V4) == 0 && len(item.V6) == 0) {
			continue
		}
		activeLists = append(activeLists, item)
	}

	if len(activeLists) == 0 || (len(tcpClean) == 0 && len(udpClean) == 0) {
		var drained []wire.IPListHit
		if m.state == tableStateActive {
			drained = m.readHitsLocked(ctx)
		}
		if m.state == tableStateActive || m.state == tableStateUnknown {
			wasUnknown := m.state == tableStateUnknown
			script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPListTableName, IPListTableName)
			if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
				m.checked = true
				m.available = false
				m.lastErr = err.Error()
				if wasUnknown && (errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission)) {
					m.state = tableStateClean
				}
				return drained, err
			}
			m.checked = true
			m.available = true
			m.lastErr = ""
			m.state = tableStateClean
		}
		m.resetLoadedLocked()
		return drained, nil
	}

	// 表已在内核中：优先走增量路径（只更新端口/Allow、原地增删 ≤ 2000 条、或预装新集合后原子切换）。
	if m.state == tableStateActive {
		return m.syncIncrementalLocked(ctx, tcpClean, udpClean, activeLists, allowV4Clean, allowV6Clean)
	}

	// 首次建表或从 unknown/clean 恢复：单事务全量建表。
	return m.syncFullLocked(ctx, tcpClean, udpClean, activeLists, allowV4Clean, allowV6Clean)
}

func (m *IPListManager) syncFullLocked(
	ctx context.Context,
	tcpPorts, udpPorts []int,
	lists []IPListSyncItem,
	allowV4, allowV6 []netip.Prefix,
) ([]wire.IPListHit, error) {
	t := IPListTableName
	var b strings.Builder
	estCap := 1024 + len(allowV4)*22 + len(allowV6)*44
	for _, item := range lists {
		estCap += 256 + len(item.V4)*22 + len(item.V6)*44
	}
	b.Grow(estCap)
	fmt.Fprintf(&b, "add table inet %s\n", t)
	fmt.Fprintf(&b, "delete table inet %s\n", t)
	fmt.Fprintf(&b, "add table inet %s\n", t)
	fmt.Fprintf(&b, "add set inet %s lease { type inet_proto; flags timeout; }\n", t)
	fmt.Fprintf(&b, "add element inet %s lease { tcp timeout %ds, udp timeout %ds }\n", t, m.leaseSec, m.leaseSec)

	fmt.Fprintf(&b, "add set inet %s allow_v4 { type ipv4_addr; flags interval; auto-merge; }\n", t)
	if len(allowV4) > 0 {
		writePrefixElemChunks(&b, "add", t, "allow_v4", allowV4)
	}
	fmt.Fprintf(&b, "add set inet %s allow_v6 { type ipv6_addr; flags interval; auto-merge; }\n", t)
	if len(allowV6) > 0 {
		writePrefixElemChunks(&b, "add", t, "allow_v6", allowV6)
	}
	fmt.Fprintf(&b, "add set inet %s ports_tcp { type inet_service; flags interval; auto-merge; }\n", t)
	if len(tcpPorts) > 0 {
		fmt.Fprintf(&b, "add element inet %s ports_tcp { %s }\n", t, joinPorts(tcpPorts))
	}
	fmt.Fprintf(&b, "add set inet %s ports_udp { type inet_service; flags interval; auto-merge; }\n", t)
	if len(udpPorts) > 0 {
		fmt.Fprintf(&b, "add element inet %s ports_udp { %s }\n", t, joinPorts(udpPorts))
	}

	nextLoaded := make(map[int64]*loadedNFTList, len(lists))
	nextOrder := make([]int64, 0, len(lists))
	for _, item := range lists {
		fmt.Fprintf(&b, "add counter inet %s c_%d_conn\n", t, item.ID)
		fmt.Fprintf(&b, "add counter inet %s c_%d_pkt\n", t, item.ID)

		ll := &loadedNFTList{
			id:      item.ID,
			sha256:  item.SHA256,
			observe: item.Observe,
			v4:      item.V4,
			v6:      item.V6,
		}
		if len(item.V4) > 0 {
			ll.v4Set = listSetName(item.ID, item.SHA256, "v4")
			fmt.Fprintf(&b, "add set inet %s %s { type ipv4_addr; flags interval; }\n", t, ll.v4Set)
			writePrefixElemChunks(&b, "add", t, ll.v4Set, item.V4)
		}
		if len(item.V6) > 0 {
			ll.v6Set = listSetName(item.ID, item.SHA256, "v6")
			fmt.Fprintf(&b, "add set inet %s %s { type ipv6_addr; flags interval; }\n", t, ll.v6Set)
			writePrefixElemChunks(&b, "add", t, ll.v6Set, item.V6)
		}
		nextLoaded[item.ID] = ll
		nextOrder = append(nextOrder, item.ID)
	}

	fmt.Fprintf(&b, "add chain inet %s input { type filter hook input priority filter; policy accept; }\n", t)
	writeIPListInputRules(&b, t, nextLoaded, nextOrder)

	if _, err := m.runner.Run(ctx, b.String(), "-f", "-"); err != nil {
		m.checked = true
		if m.state != tableStateActive || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission) {
			m.available = false
		}
		m.lastErr = err.Error()
		return nil, err
	}

	m.checked = true
	m.available = true
	m.lastErr = ""
	m.state = tableStateActive
	m.loaded = nextLoaded
	m.loadedOrder = nextOrder
	m.lastTCP = tcpPorts
	m.lastUDP = udpPorts
	m.lastAllowV4 = allowV4
	m.lastAllowV6 = allowV6
	m.prevConns = make(map[int64]uint64, len(nextLoaded))
	m.prevPackets = make(map[int64]uint64, len(nextLoaded))
	return nil, nil
}

func (m *IPListManager) syncIncrementalLocked(
	ctx context.Context,
	tcpPorts, udpPorts []int,
	lists []IPListSyncItem,
	allowV4, allowV6 []netip.Prefix,
) ([]wire.IPListHit, error) {
	t := IPListTableName

	type setDiff struct {
		setName string
		removed []netip.Prefix
		added   []netip.Prefix
	}
	var inPlaceDiffs []setDiff
	var preloadSets []struct {
		name     string
		isV6     bool
		prefixes []netip.Prefix
	}
	var setsToDelete []string
	var newCounterIDs []int64
	var delCounterIDs []int64

	nextLoaded := make(map[int64]*loadedNFTList, len(lists))
	nextOrder := make([]int64, 0, len(lists))
	rulesChanged := false

	desiredIDs := make(map[int64]struct{}, len(lists))
	for _, item := range lists {
		desiredIDs[item.ID] = struct{}{}
		nextOrder = append(nextOrder, item.ID)
		old, exists := m.loaded[item.ID]
		if !exists {
			rulesChanged = true
			newCounterIDs = append(newCounterIDs, item.ID)
			ll := &loadedNFTList{
				id:      item.ID,
				sha256:  item.SHA256,
				observe: item.Observe,
				v4:      item.V4,
				v6:      item.V6,
			}
			if len(item.V4) > 0 {
				ll.v4Set = listSetName(item.ID, item.SHA256, "v4")
				preloadSets = append(preloadSets, struct {
					name     string
					isV6     bool
					prefixes []netip.Prefix
				}{name: ll.v4Set, isV6: false, prefixes: item.V4})
			}
			if len(item.V6) > 0 {
				ll.v6Set = listSetName(item.ID, item.SHA256, "v6")
				preloadSets = append(preloadSets, struct {
					name     string
					isV6     bool
					prefixes []netip.Prefix
				}{name: ll.v6Set, isV6: true, prefixes: item.V6})
			}
			nextLoaded[item.ID] = ll
			continue
		}

		if old.observe != item.Observe {
			rulesChanged = true
		}

		ll := &loadedNFTList{
			id:      item.ID,
			sha256:  item.SHA256,
			observe: item.Observe,
			v4Set:   old.v4Set,
			v6Set:   old.v6Set,
			v4:      item.V4,
			v6:      item.V6,
		}

		// 若 SHA256 相同，内容未变，完全复用旧集合
		if old.sha256 != item.SHA256 {
			// IPv4 集合处理
			if len(item.V4) == 0 {
				if old.v4Set != "" {
					setsToDelete = append(setsToDelete, old.v4Set)
					ll.v4Set = ""
					rulesChanged = true
				}
			} else if old.v4Set != "" {
				rem, add := diffSortedPrefixes(old.v4, item.V4)
				if len(rem)+len(add) == 0 {
					// 内容无变化
				} else if len(rem)+len(add) <= ipListIncrementalDiffLimit {
					inPlaceDiffs = append(inPlaceDiffs, setDiff{setName: old.v4Set, removed: rem, added: add})
				} else {
					newName := uniqueSetName(item.ID, item.SHA256, "v4", old.v4Set)
					preloadSets = append(preloadSets, struct {
						name     string
						isV6     bool
						prefixes []netip.Prefix
					}{name: newName, isV6: false, prefixes: item.V4})
					setsToDelete = append(setsToDelete, old.v4Set)
					ll.v4Set = newName
					rulesChanged = true
				}
			} else {
				newName := listSetName(item.ID, item.SHA256, "v4")
				preloadSets = append(preloadSets, struct {
					name     string
					isV6     bool
					prefixes []netip.Prefix
				}{name: newName, isV6: false, prefixes: item.V4})
				ll.v4Set = newName
				rulesChanged = true
			}

			// IPv6 集合处理
			if len(item.V6) == 0 {
				if old.v6Set != "" {
					setsToDelete = append(setsToDelete, old.v6Set)
					ll.v6Set = ""
					rulesChanged = true
				}
			} else if old.v6Set != "" {
				rem, add := diffSortedPrefixes(old.v6, item.V6)
				if len(rem)+len(add) == 0 {
					// 内容无变化
				} else if len(rem)+len(add) <= ipListIncrementalDiffLimit {
					inPlaceDiffs = append(inPlaceDiffs, setDiff{setName: old.v6Set, removed: rem, added: add})
				} else {
					newName := uniqueSetName(item.ID, item.SHA256, "v6", old.v6Set)
					preloadSets = append(preloadSets, struct {
						name     string
						isV6     bool
						prefixes []netip.Prefix
					}{name: newName, isV6: true, prefixes: item.V6})
					setsToDelete = append(setsToDelete, old.v6Set)
					ll.v6Set = newName
					rulesChanged = true
				}
			} else {
				newName := listSetName(item.ID, item.SHA256, "v6")
				preloadSets = append(preloadSets, struct {
					name     string
					isV6     bool
					prefixes []netip.Prefix
				}{name: newName, isV6: true, prefixes: item.V6})
				ll.v6Set = newName
				rulesChanged = true
			}
		}

		nextLoaded[item.ID] = ll
	}

	for oldID, old := range m.loaded {
		if _, still := desiredIDs[oldID]; !still {
			rulesChanged = true
			if old.v4Set != "" {
				setsToDelete = append(setsToDelete, old.v4Set)
			}
			if old.v6Set != "" {
				setsToDelete = append(setsToDelete, old.v6Set)
			}
			delCounterIDs = append(delCounterIDs, oldID)
		}
	}
	if !slices.Equal(m.loadedOrder, nextOrder) {
		rulesChanged = true
	}

	portsChanged := !slices.Equal(m.lastTCP, tcpPorts) || !slices.Equal(m.lastUDP, udpPorts)
	allowChanged := !slices.Equal(m.lastAllowV4, allowV4) || !slices.Equal(m.lastAllowV6, allowV6)

	// 1. 预装新集合（旧规则和旧集合在此期间继续生效，零空窗）
	for _, ps := range preloadSets {
		var pb strings.Builder
		typ := "ipv4_addr"
		perPrefix := 22
		if ps.isV6 {
			typ = "ipv6_addr"
			perPrefix = 44
		}
		pb.Grow(128 + len(ps.prefixes)*perPrefix)
		fmt.Fprintf(&pb, "add set inet %s %s { type %s; flags interval; }\n", t, ps.name, typ)
		writePrefixElemChunks(&pb, "add", t, ps.name, ps.prefixes)
		if _, err := m.runner.Run(ctx, pb.String(), "-f", "-"); err != nil {
			// 增量预装失败（例如外部手工删了表），退回全量原子重建一次
			m.log.Debug("incremental preload failed, falling back to full rebuild", "set", ps.name, "err", err)
			return m.syncFullLocked(ctx, tcpPorts, udpPorts, lists, allowV4, allowV6)
		}
	}

	// 若即将删除旧名单的计数器，先采集一次增量避免丢失
	var drained []wire.IPListHit
	if len(delCounterIDs) > 0 {
		drained = m.readHitsLocked(ctx)
	}

	// 2. 单个原子切换事务：原地增删元素 + 更新端口/Allow + 刷新 lease + 切换链规则 + 删除旧集合/旧计数器
	var sb strings.Builder
	for _, d := range inPlaceDiffs {
		if len(d.removed) > 0 {
			writePrefixElemChunks(&sb, "delete", t, d.setName, d.removed)
		}
		if len(d.added) > 0 {
			writePrefixElemChunks(&sb, "add", t, d.setName, d.added)
		}
	}
	if allowChanged {
		fmt.Fprintf(&sb, "flush set inet %s allow_v4\n", t)
		if len(allowV4) > 0 {
			writePrefixElemChunks(&sb, "add", t, "allow_v4", allowV4)
		}
		fmt.Fprintf(&sb, "flush set inet %s allow_v6\n", t)
		if len(allowV6) > 0 {
			writePrefixElemChunks(&sb, "add", t, "allow_v6", allowV6)
		}
	}
	if portsChanged {
		fmt.Fprintf(&sb, "flush set inet %s ports_tcp\n", t)
		if len(tcpPorts) > 0 {
			fmt.Fprintf(&sb, "add element inet %s ports_tcp { %s }\n", t, joinPorts(tcpPorts))
		}
		fmt.Fprintf(&sb, "flush set inet %s ports_udp\n", t)
		if len(udpPorts) > 0 {
			fmt.Fprintf(&sb, "add element inet %s ports_udp { %s }\n", t, joinPorts(udpPorts))
		}
	}
	for _, id := range newCounterIDs {
		fmt.Fprintf(&sb, "add counter inet %s c_%d_conn\n", t, id)
		fmt.Fprintf(&sb, "add counter inet %s c_%d_pkt\n", t, id)
	}
	if rulesChanged {
		fmt.Fprintf(&sb, "flush chain inet %s input\n", t)
		writeIPListInputRules(&sb, t, nextLoaded, nextOrder)
	}
	for _, oldSet := range setsToDelete {
		fmt.Fprintf(&sb, "delete set inet %s %s\n", t, oldSet)
	}
	for _, id := range delCounterIDs {
		fmt.Fprintf(&sb, "delete counter inet %s c_%d_conn\n", t, id)
		fmt.Fprintf(&sb, "delete counter inet %s c_%d_pkt\n", t, id)
	}
	// 同步刷新 lease 租约
	fmt.Fprintf(&sb, "flush set inet %s lease\n", t)
	fmt.Fprintf(&sb, "add element inet %s lease { tcp timeout %ds, udp timeout %ds }\n", t, m.leaseSec, m.leaseSec)

	if _, err := m.runner.Run(ctx, sb.String(), "-f", "-"); err != nil {
		// 增量事务失败（如内核表被外部清空），回退全量重建
		m.log.Debug("incremental switchover failed, falling back to full rebuild", "err", err)
		fullDrained, fullErr := m.syncFullLocked(ctx, tcpPorts, udpPorts, lists, allowV4, allowV6)
		if len(drained) > 0 {
			fullDrained = append(drained, fullDrained...)
		}
		return fullDrained, fullErr
	}

	m.checked = true
	m.available = true
	m.lastErr = ""
	m.loaded = nextLoaded
	m.loadedOrder = nextOrder
	m.lastTCP = tcpPorts
	m.lastUDP = udpPorts
	m.lastAllowV4 = allowV4
	m.lastAllowV6 = allowV6
	for _, id := range delCounterIDs {
		delete(m.prevConns, id)
		delete(m.prevPackets, id)
	}
	return drained, nil
}

// ReadHits 读取 inet zproxy_iplist 中各名单命名计数器的增量（Count = SYN/UDP新流，Packets = 丢弃/观察包数）。
func (m *IPListManager) ReadHits(ctx context.Context) []wire.IPListHit {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive || !m.available {
		return nil
	}
	return m.readHitsLocked(ctx)
}

func (m *IPListManager) readHitsLocked(ctx context.Context) []wire.IPListHit {
	out, err := m.runner.Run(ctx, "", "-j", "list", "counters", "table", "inet", IPListTableName)
	if err != nil {
		return nil
	}
	counters := parseNamedCounters(out)
	if len(counters) == 0 {
		return nil
	}
	now := m.nowFn().Unix()
	type acc struct {
		conns   uint64
		packets uint64
	}
	byID := make(map[int64]*acc)
	for name, pkts := range counters {
		id, isConn, ok := parseListCounterName(name)
		if !ok {
			continue
		}
		var prevMap map[int64]uint64
		if isConn {
			prevMap = m.prevConns
		} else {
			prevMap = m.prevPackets
		}
		prev := prevMap[id]
		var delta uint64
		if pkts >= prev {
			delta = pkts - prev
		} else {
			delta = pkts
		}
		prevMap[id] = pkts
		if delta == 0 {
			continue
		}
		a := byID[id]
		if a == nil {
			a = &acc{}
			byID[id] = a
		}
		if isConn {
			a.conns += delta
		} else {
			a.packets += delta
		}
	}
	hits := make([]wire.IPListHit, 0, len(byID))
	for id, a := range byID {
		if a.conns > 0 || a.packets > 0 {
			hits = append(hits, wire.IPListHit{
				ListID:   id,
				Count:    int64(a.conns),
				Packets:  int64(a.packets),
				LastSeen: now,
			})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].ListID < hits[j].ListID })
	return hits
}

func writeIPListInputRules(b *strings.Builder, table string, loaded map[int64]*loadedNFTList, order []int64) {
	// 1. 租约门控：Agent 停止续租后 15 分钟 tcp/udp 从 @lease 过期，整张表自动放行失效
	fmt.Fprintf(b, "add rule inet %s input meta l4proto != @lease return\n", table)
	// 2. Allow 永远优先
	fmt.Fprintf(b, "add rule inet %s input ip saddr @allow_v4 return\n", table)
	fmt.Fprintf(b, "add rule inet %s input ip6 saddr @allow_v6 return\n", table)

	emit := func(ll *loadedNFTList) {
		verdict := "drop"
		if ll.observe {
			// observe 命中后 return 离开本链（policy accept），既放行又确保后续 observe 名单不重复计数
			verdict = "return"
		}
		if ll.v4Set != "" {
			fmt.Fprintf(b, "add rule inet %s input tcp dport @ports_tcp ip saddr @%s tcp flags & (fin|syn|rst|ack) == syn counter name c_%d_conn\n", table, ll.v4Set, ll.id)
			fmt.Fprintf(b, "add rule inet %s input tcp dport @ports_tcp ip saddr @%s counter name c_%d_pkt %s\n", table, ll.v4Set, ll.id, verdict)
			fmt.Fprintf(b, "add rule inet %s input udp dport @ports_udp ip saddr @%s ct state new counter name c_%d_conn\n", table, ll.v4Set, ll.id)
			fmt.Fprintf(b, "add rule inet %s input udp dport @ports_udp ip saddr @%s counter name c_%d_pkt %s\n", table, ll.v4Set, ll.id, verdict)
		}
		if ll.v6Set != "" {
			fmt.Fprintf(b, "add rule inet %s input tcp dport @ports_tcp ip6 saddr @%s tcp flags & (fin|syn|rst|ack) == syn counter name c_%d_conn\n", table, ll.v6Set, ll.id)
			fmt.Fprintf(b, "add rule inet %s input tcp dport @ports_tcp ip6 saddr @%s counter name c_%d_pkt %s\n", table, ll.v6Set, ll.id, verdict)
			fmt.Fprintf(b, "add rule inet %s input udp dport @ports_udp ip6 saddr @%s ct state new counter name c_%d_conn\n", table, ll.v6Set, ll.id)
			fmt.Fprintf(b, "add rule inet %s input udp dport @ports_udp ip6 saddr @%s counter name c_%d_pkt %s\n", table, ll.v6Set, ll.id, verdict)
		}
	}

	// 3. 先全部 block 名单，再全部 observe 名单，确保同时命中时永远优先计在第一个 block 名单
	for _, id := range order {
		if ll := loaded[id]; ll != nil && !ll.observe {
			emit(ll)
		}
	}
	for _, id := range order {
		if ll := loaded[id]; ll != nil && ll.observe {
			emit(ll)
		}
	}
}

func writePrefixElemChunks(b *strings.Builder, op, table, setName string, prefixes []netip.Prefix) {
	for i := 0; i < len(prefixes); i += ipListElemChunkSize {
		end := min(i+ipListElemChunkSize, len(prefixes))
		fmt.Fprintf(b, "%s element inet %s %s { ", op, table, setName)
		for j := i; j < end; j++ {
			if j > i {
				b.WriteString(", ")
			}
			b.WriteString(prefixes[j].Masked().String())
		}
		b.WriteString(" }\n")
	}
}

func listSetName(id int64, sha string, fam string) string {
	short := shortSHA(sha)
	return fmt.Sprintf("l_%d_%s_%s", id, short, fam)
}

func uniqueSetName(id int64, sha, fam, avoid string) string {
	cand := listSetName(id, sha, fam)
	if cand != avoid {
		return cand
	}
	return cand + "_n"
}

func shortSHA(sha string) string {
	var b strings.Builder
	for i := 0; i < len(sha) && b.Len() < 8; i++ {
		c := sha[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			b.WriteByte(c)
		} else if c >= 'A' && c <= 'F' {
			b.WriteByte(c + ('a' - 'A'))
		}
	}
	if b.Len() == 0 {
		return "00000000"
	}
	return b.String()
}

func dedupSortedPrefixes(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	cp := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if p.IsValid() {
			cp = append(cp, p.Masked())
		}
	}
	sort.Slice(cp, func(i, j int) bool { return comparePrefix(cp[i], cp[j]) < 0 })
	out := cp[:0]
	for _, p := range cp {
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	return out
}

// diffSortedPrefixes 在 O(N+M) 内计算两个已排序前缀切片的差集（removed, added）。
func diffSortedPrefixes(oldList, newList []netip.Prefix) (removed, added []netip.Prefix) {
	i, j := 0, 0
	for i < len(oldList) && j < len(newList) {
		c := comparePrefix(oldList[i], newList[j])
		switch {
		case c == 0:
			i++
			j++
		case c < 0:
			removed = append(removed, oldList[i])
			i++
		default:
			added = append(added, newList[j])
			j++
		}
	}
	for ; i < len(oldList); i++ {
		removed = append(removed, oldList[i])
	}
	for ; j < len(newList); j++ {
		added = append(added, newList[j])
	}
	return removed, added
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	if a.Bits() < b.Bits() {
		return -1
	}
	if a.Bits() > b.Bits() {
		return 1
	}
	return 0
}

func parseNamedCounters(raw []byte) map[string]uint64 {
	var doc struct {
		NFTables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	out := make(map[string]uint64)
	for _, item := range doc.NFTables {
		if item.Counter != nil && item.Counter.Name != "" {
			out[item.Counter.Name] = item.Counter.Packets
		}
	}
	return out
}

func parseListCounterName(name string) (id int64, isConn bool, ok bool) {
	if !strings.HasPrefix(name, "c_") {
		return 0, false, false
	}
	rest := strings.TrimPrefix(name, "c_")
	if strings.HasSuffix(rest, "_conn") {
		idStr := strings.TrimSuffix(rest, "_conn")
		v, err := strconv.ParseInt(idStr, 10, 64)
		return v, true, err == nil && v > 0
	}
	if strings.HasSuffix(rest, "_pkt") {
		idStr := strings.TrimSuffix(rest, "_pkt")
		v, err := strconv.ParseInt(idStr, 10, 64)
		return v, false, err == nil && v > 0
	}
	return 0, false, false
}
