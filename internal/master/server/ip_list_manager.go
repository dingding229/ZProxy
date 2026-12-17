package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/iplist"
	"zproxy/internal/master/store"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const (
	ipListPushDebounce     = 500 * time.Millisecond
	ipListRefreshTickEvery = 1 * time.Minute
)

type ipListNodeReportState struct {
	State     string
	Error     string
	Revision  int64
	UpdatedAt int64
}

// IPListNodeStatus 对应 GET /api/ip-lists/nodes 单条响应。
type IPListNodeStatus struct {
	NodeID         int64  `json:"node_id"`
	NodeName       string `json:"node_name"`
	Online         bool   `json:"online"`
	State          string `json:"state"` // ok | userspace_only | error | pending
	Error          string `json:"error"`
	Revision       int64  `json:"revision"`
	TargetRevision int64  `json:"target_revision"`
	UpdatedAt      int64  `json:"updated_at"`
}

type ipListManager struct {
	store   *store.Store
	hub     *hub.Hub
	ipgeo   *ipgeo.Service
	files   *iplist.FileStore
	fetcher *iplist.Fetcher
	log     *slog.Logger
	now     func() time.Time

	revMu   sync.Mutex
	lastRev int64

	nodeLocksMu sync.Mutex
	nodeLocks   map[int64]*sync.Mutex

	pushMu      sync.Mutex
	pushAll     bool
	pushNodes   map[int64]struct{}
	pushTimer   *time.Timer
	pushStopped bool
	debounce    time.Duration

	statusMu       sync.RWMutex
	nodeReports    map[int64]ipListNodeReportState
	targetRevision map[int64]int64

	// 串行化名单生成/拉取，保证同一时间只跑一个
	genMu            sync.Mutex
	gcMu             sync.Mutex // 保护「写文件 + 写库」与 GC 互斥，防止并发 GC 误删新写文件
	skipDropMu       sync.Mutex
	skipDrop         map[int64]bool
	queueMu          sync.Mutex
	queueSet         map[int64]struct{}
	queueOrder       []int64
	queueWake        chan struct{}
	pushAfterRestore atomic.Bool
}

func newIPListManager(st *store.Store, h *hub.Hub, geo *ipgeo.Service, dataDir string, log *slog.Logger, nowFn func() time.Time) *ipListManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &ipListManager{
		store:          st,
		hub:            h,
		ipgeo:          geo,
		files:          iplist.NewFileStore(dataDir),
		fetcher:        iplist.DefaultFetcher(),
		log:            log,
		now:            nowFn,
		nodeLocks:      make(map[int64]*sync.Mutex),
		pushNodes:      make(map[int64]struct{}),
		debounce:       ipListPushDebounce,
		nodeReports:    make(map[int64]ipListNodeReportState),
		targetRevision: make(map[int64]int64),
		skipDrop:       make(map[int64]bool),
		queueSet:       make(map[int64]struct{}),
		queueWake:      make(chan struct{}, 1),
	}
}

func (m *ipListManager) initRevision(ctx context.Context) {
	if m == nil {
		return
	}
	var saved int64
	if m.store != nil {
		if v, err := m.store.LoadIPListRevision(ctx); err == nil {
			saved = v
		}
	}
	nowMs := m.now().UnixMilli()
	m.revMu.Lock()
	if saved > m.lastRev {
		m.lastRev = saved
	}
	if nowMs > m.lastRev {
		m.lastRev = nowMs
	}
	cur := m.lastRev
	m.revMu.Unlock()
	if m.store != nil && cur > saved {
		if err := m.store.SaveIPListRevision(ctx, cur); err != nil {
			m.log.Warn("save ip_list_revision on init failed", "rev", cur, "err", err)
		}
	}
}

func (m *ipListManager) nextRevision(ctx context.Context) int64 {
	m.revMu.Lock()
	defer m.revMu.Unlock()
	nowMs := m.now().UnixMilli()
	candidate := m.lastRev + 1
	if nowMs > m.lastRev {
		candidate = nowMs
	}
	if m.store != nil {
		if err := m.store.SaveIPListRevision(ctx, candidate); err != nil {
			m.log.Warn("save ip_list_revision failed", "rev", candidate, "err", err)
		}
	}
	// FA-B-L16：无论持久化是否失败，均推进内存水位，避免同毫秒重发产生相同 revision 被 Agent 去重忽略。
	m.lastRev = candidate
	return candidate
}

func (m *ipListManager) nodeLock(nodeID int64) *sync.Mutex {
	m.nodeLocksMu.Lock()
	mu, ok := m.nodeLocks[nodeID]
	if !ok {
		mu = &sync.Mutex{}
		m.nodeLocks[nodeID] = mu
	}
	m.nodeLocksMu.Unlock()
	return mu
}

// Start 启动后台单 worker 生成循环与 URL 定时刷新循环（不阻塞主控启动），并纳入可选 WaitGroup。
func (m *ipListManager) Start(ctx context.Context, wg *sync.WaitGroup) {
	if m == nil {
		return
	}
	m.initRevision(ctx)
	run := func(fn func(context.Context)) {
		if wg != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				fn(ctx)
			}()
			return
		}
		go fn(ctx)
	}
	run(m.workerLoop)
	run(m.refreshLoop)
	// 启动后异步补齐缺失正文文件的名单
	run(func(c context.Context) { m.enqueueMissingFiles(c) })
}

func (m *ipListManager) Stop() {
	if m == nil {
		return
	}
	m.pushMu.Lock()
	m.pushStopped = true
	if m.pushTimer != nil {
		m.pushTimer.Stop()
		m.pushTimer = nil
	}
	m.pushMu.Unlock()
}

func (m *ipListManager) enqueueMissingFiles(ctx context.Context) (missingEnabled int) {
	return m.enqueueMissingFilesWithRestoreFlag(ctx, false)
}

func (m *ipListManager) enqueueMissingFilesWithRestoreFlag(ctx context.Context, setPushAfterRestore bool) (missingEnabled int) {
	if m == nil || m.store == nil {
		return 0
	}
	lists, err := m.store.ListIPLists(ctx)
	if err != nil {
		m.log.Warn("ip_list startup scan failed", "err", err)
		return 0
	}
	var toEnqueue []int64
	hasGeoList := false
	for _, l := range lists {
		if l.Kind == store.IPListKindCountry || l.Kind == store.IPListKindASN {
			hasGeoList = true
		}
		if l.SHA256 == "" || !m.files.Exists(l.SHA256) {
			toEnqueue = append(toEnqueue, l.ID)
			if l.Enabled {
				missingEnabled++
			}
		}
	}
	// GEOFIX：若存在国家/ASN 名单且内置 IP 库数据签名发生变化（如升级后引入 DB-IP Country Lite），自动重编译全部国家/ASN 名单。
	if hasGeoList && m.ipgeo != nil {
		if curSig := m.ipgeo.DataSignature(); curSig != "" {
			savedSig, _ := m.store.GetSetting(ctx, "ipgeo.last_compiled_sig")
			if savedSig != curSig {
				for _, l := range lists {
					if l.Kind == store.IPListKindCountry || l.Kind == store.IPListKindASN {
						toEnqueue = append(toEnqueue, l.ID)
					}
				}
				_ = m.store.SetSetting(ctx, "ipgeo.last_compiled_sig", curSig)
			}
		}
	}
	if len(toEnqueue) == 0 {
		return 0
	}
	m.queueMu.Lock()
	for _, id := range toEnqueue {
		if _, exists := m.queueSet[id]; !exists {
			m.queueSet[id] = struct{}{}
			m.queueOrder = append(m.queueOrder, id)
		}
	}
	if setPushAfterRestore && missingEnabled > 0 {
		m.pushAfterRestore.Store(true)
	}
	m.queueMu.Unlock()
	select {
	case m.queueWake <- struct{}{}:
	default:
	}
	return missingEnabled
}

// EnqueueRefresh 将单条名单加入后台串行生成队列。
func (m *ipListManager) EnqueueRefresh(listID int64) {
	if m == nil || listID <= 0 {
		return
	}
	m.queueMu.Lock()
	if _, exists := m.queueSet[listID]; !exists {
		m.queueSet[listID] = struct{}{}
		m.queueOrder = append(m.queueOrder, listID)
	}
	m.queueMu.Unlock()
	select {
	case m.queueWake <- struct{}{}:
	default:
	}
}

// EnqueueRefreshNoDrop 将单条名单加入队列并跳过下一次骤降保护（URL 变更后首次拉取）。
func (m *ipListManager) EnqueueRefreshNoDrop(listID int64) {
	if m == nil || listID <= 0 {
		return
	}
	m.skipDropMu.Lock()
	m.skipDrop[listID] = true
	m.skipDropMu.Unlock()
	m.EnqueueRefresh(listID)
}

func (m *ipListManager) consumeSkipDrop(listID int64) bool {
	m.skipDropMu.Lock()
	defer m.skipDropMu.Unlock()
	if m.skipDrop[listID] {
		delete(m.skipDrop, listID)
		return true
	}
	return false
}

// EnqueueRebuildBySHA 在发现正文文件损坏时，将引用该 sha256 的名单加入后台重建队列。
func (m *ipListManager) EnqueueRebuildBySHA(ctx context.Context, sha string) {
	if m == nil || m.store == nil || !iplist.IsValidSHA256(sha) {
		return
	}
	ids, err := m.store.ListIPListIDsBySHA(ctx, sha)
	if err != nil {
		return
	}
	for _, id := range ids {
		m.EnqueueRefresh(id)
	}
}

func (m *ipListManager) popQueuedOrConsumeRestore() (int64, bool, bool) {
	m.queueMu.Lock()
	defer m.queueMu.Unlock()
	if len(m.queueOrder) == 0 {
		return 0, false, m.pushAfterRestore.Swap(false)
	}
	id := m.queueOrder[0]
	m.queueOrder = m.queueOrder[1:]
	delete(m.queueSet, id)
	return id, true, false
}

func (m *ipListManager) workerLoop(ctx context.Context) {
	for {
		for {
			if ctx.Err() != nil {
				return
			}
			id, ok, pushAll := m.popQueuedOrConsumeRestore()
			if !ok {
				if pushAll {
					m.SchedulePushAll()
				}
				break
			}
			if _, err := m.RefreshListSync(ctx, id, false); err != nil && !errors.Is(err, store.ErrNotFound) {
				m.log.Warn("background ip_list refresh failed", "list_id", id, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-m.queueWake:
		}
	}
}

func (m *ipListManager) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(ipListRefreshTickEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			func() {
				done := watchdog.Begin("ip_list_refresh")
				defer done(nil)
				m.enqueueDueURLLists(ctx)
			}()
		}
	}
}

func (m *ipListManager) enqueueDueURLLists(ctx context.Context) {
	if m == nil || m.store == nil {
		return
	}
	lists, err := m.store.ListIPLists(ctx)
	if err != nil {
		return
	}
	nowUnix := m.now().Unix()
	for _, l := range lists {
		if l.Kind != store.IPListKindURL || !l.Enabled {
			continue
		}
		hours := l.RefreshHours
		if hours < 1 {
			hours = 24
		}
		if l.LastFetchAt == 0 || nowUnix-l.LastFetchAt >= int64(hours)*3600 {
			m.EnqueueRefresh(l.ID)
		}
	}
}

// OnIPGeoUpdated 在内置 IP 库更新或回滚后触发：重新生成全部 country/asn 名单（内容不变不下发）。
func (m *ipListManager) OnIPGeoUpdated() {
	if m == nil || m.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lists, err := m.store.ListIPLists(ctx)
	if err != nil {
		m.log.Warn("list ip_lists on ipgeo update failed", "err", err)
		return
	}
	for _, l := range lists {
		if l.Kind == store.IPListKindCountry || l.Kind == store.IPListKindASN {
			m.EnqueueRefresh(l.ID)
		}
	}
	if m.ipgeo != nil {
		if curSig := m.ipgeo.DataSignature(); curSig != "" {
			_ = m.store.SetSetting(ctx, "ipgeo.last_compiled_sig", curSig)
		}
	}
}

// OnDatabaseRestored 在数据库备份恢复后重置状态、推进单调版本并自动重建缺失的名单文件。
func (m *ipListManager) OnDatabaseRestored(ctx context.Context) {
	if m == nil {
		return
	}
	m.initRevision(ctx)
	_ = m.nextRevision(ctx)

	m.statusMu.Lock()
	clear(m.nodeReports)
	clear(m.targetRevision)
	m.statusMu.Unlock()

	missingEnabled := m.enqueueMissingFilesWithRestoreFlag(ctx, true)
	// M9：仅已启用名单缺失时暂缓立即推送；已与入队同锁置位 pushAfterRestore，队列排空后必定补推全节点，
	// 防止单节点名单或不可达 URL 导致其余节点残留旧名单，也避免 worker 抢先排空漏推。
	if missingEnabled == 0 {
		m.SchedulePushAll()
	}
}

// BuildListContent 根据来源类型生成规范化 CIDR 列表与 SHA256。
func (m *ipListManager) BuildListContent(ctx context.Context, kind string, countryCodes []string, asns []uint32, rawURL string) (*iplist.BuiltList, error) {
	switch kind {
	case store.IPListKindCountry:
		if len(countryCodes) == 0 {
			return nil, fmt.Errorf("请至少选择一个国家/地区")
		}
		v4, v6, err := m.ipgeo.ExtractCountryRanges(countryCodes)
		if err != nil {
			return nil, fmt.Errorf("内置 IP 库不可用，无法生成国家名单: %w", err)
		}
		return iplist.BuildFromRanges(v4, v6, iplist.MaxPrefixesPerList)

	case store.IPListKindASN:
		if len(asns) == 0 {
			return nil, fmt.Errorf("请至少选择一个 ASN")
		}
		v4, v6, err := m.ipgeo.ExtractASNRanges(asns)
		if err != nil {
			return nil, fmt.Errorf("内置 ASN 库不可用，无法生成运营商名单: %w", err)
		}
		return iplist.BuildFromRanges(v4, v6, iplist.MaxPrefixesPerList)

	case store.IPListKindURL:
		if _, err := iplist.ValidateFetchURL(rawURL); err != nil {
			return nil, err
		}
		raw, err := m.fetcher.Fetch(ctx, rawURL)
		if err != nil {
			return nil, err
		}
		v4, v6, err := iplist.ParseTextList(bytes.NewReader(raw), iplist.MaxFetchBytes)
		if err != nil {
			return nil, err
		}
		return iplist.BuildFromRanges(v4, v6, iplist.MaxPrefixesPerList)

	default:
		return nil, fmt.Errorf("不支持的名单类型: %s", kind)
	}
}

// RefreshListSync 串行执行单条名单的生成/拉取，落盘并按需触发节点下发。
// manual=true 表示管理员手动点击刷新（跳过 >90% 骤降拦截，仅拒绝空结果/拉取失败/超限）。
func (m *ipListManager) RefreshListSync(ctx context.Context, listID int64, manual bool) (store.IPList, error) {
	if m == nil || m.store == nil {
		return store.IPList{}, fmt.Errorf("ip_list manager unavailable")
	}
	m.genMu.Lock()
	defer m.genMu.Unlock()

	cur, err := m.store.GetIPList(ctx, listID)
	if err != nil {
		return store.IPList{}, err
	}

	asnNums := make([]uint32, 0, len(cur.ASNs))
	for _, a := range cur.ASNs {
		if a.ASN > 0 {
			asnNums = append(asnNums, a.ASN)
		}
	}

	skipDrop := manual || m.consumeSkipDrop(cur.ID)

	nowUnix := m.now().Unix()
	built, berr := m.BuildListContent(ctx, cur.Kind, cur.CountryCodes, asnNums, cur.URL)
	if berr != nil {
		errMsg := berr.Error()
		_ = m.store.UpdateIPListFetchError(ctx, cur.ID, nowUnix, errMsg)
		updated, _ := m.store.GetIPList(ctx, cur.ID)
		m.enrichASNNames(&updated)
		return updated, berr
	}

	newTotal := len(built.V4Prefixes) + len(built.V6Prefixes)
	oldTotal := cur.PrefixCountV4 + cur.PrefixCountV6

	// 定时拉取 URL 名单防异常骤降保护：新条数比旧条数少 90% 以上时保留旧内容并记错误；
	// 管理员手动刷新或 URL 变更后首次拉取跳过骤降判断，防止永久卡死。
	if !skipDrop && cur.Kind == store.IPListKindURL && cur.SHA256 != "" && oldTotal > 0 && newTotal*10 < oldTotal {
		errMsg := fmt.Sprintf("订阅条数异常骤降（%d → %d，超过 90%%），已保留旧名单", oldTotal, newTotal)
		_ = m.store.UpdateIPListFetchError(ctx, cur.ID, nowUnix, errMsg)
		updated, _ := m.store.GetIPList(ctx, cur.ID)
		m.enrichASNNames(&updated)
		return updated, fmt.Errorf("%s", errMsg)
	}

	// 检查各目标节点合并后的 100,000 条上限（对 URL 名单超限时保留旧内容并记错误）
	if cur.Enabled {
		if capErr := m.checkNodePrefixCaps(ctx, cur.ID, cur.AllNodes, cur.NodeIDs, newTotal); capErr != nil {
			_ = m.store.UpdateIPListFetchError(ctx, cur.ID, nowUnix, capErr.Error())
			updated, _ := m.store.GetIPList(ctx, cur.ID)
			m.enrichASNNames(&updated)
			return updated, capErr
		}
	}

	shaChanged := cur.SHA256 != built.SHA256

	// 写文件 + 写库与 GC 互斥，避免并发 GC 删掉刚写入尚未提交到库的文件
	m.gcMu.Lock()
	rewroteFile, werr := m.writeExistingListLocked(ctx, cur.ID, built)
	if werr != nil {
		m.gcMu.Unlock()
		if errors.Is(werr, store.ErrNotFound) {
			return store.IPList{}, werr
		}
		_ = m.store.UpdateIPListFetchError(ctx, cur.ID, nowUnix, werr.Error())
		updated, _ := m.store.GetIPList(ctx, cur.ID)
		m.enrichASNNames(&updated)
		return updated, werr
	}
	uerr := m.store.UpdateIPListFetchSuccess(ctx, cur.ID, built.SHA256, len(built.V4Prefixes), len(built.V6Prefixes), nowUnix)
	m.gcMu.Unlock()
	if uerr != nil {
		m.gcFiles(ctx)
		return store.IPList{}, uerr
	}

	if shaChanged {
		m.gcFiles(ctx)
	}
	if (shaChanged || rewroteFile) && cur.Enabled {
		m.SchedulePushForList(cur.AllNodes, cur.NodeIDs)
	}

	updated, err := m.store.GetIPList(ctx, cur.ID)
	if err != nil {
		return store.IPList{}, err
	}
	m.enrichASNNames(&updated)
	return updated, nil
}

// checkNodePrefixCaps 校验若某名单（excludeID=0 表示新建）生效且含 addCount 条前缀时，
// 是否会导致任何目标节点的启用名单合计超过 MaxPrefixesPerNode (100,000)。
func (m *ipListManager) checkNodePrefixCaps(ctx context.Context, excludeID int64, allNodes bool, nodeIDs []int64, addCount int) error {
	if addCount <= 0 {
		return nil
	}
	if addCount > iplist.MaxPrefixesPerList {
		return fmt.Errorf("单个名单条数不能超过 %d（当前 %d）", iplist.MaxPrefixesPerList, addCount)
	}
	lists, err := m.store.ListIPLists(ctx)
	if err != nil {
		return err
	}
	nodes, err := m.store.ListNodes(ctx)
	if err != nil {
		return err
	}

	targetNodeSet := make(map[int64]bool, len(nodeIDs))
	for _, nid := range nodeIDs {
		targetNodeSet[nid] = true
	}

	for _, n := range nodes {
		if !allNodes && !targetNodeSet[n.ID] {
			continue
		}
		sum := addCount
		for _, l := range lists {
			if l.ID == excludeID || !l.Enabled {
				continue
			}
			if listAppliesToNode(l, n.ID) {
				sum += l.PrefixCountV4 + l.PrefixCountV6
			}
		}
		if sum > iplist.MaxPrefixesPerNode {
			return fmt.Errorf("服务器 %s 启用名单合计条数将达到 %d，超过上限 %d", n.Name, sum, iplist.MaxPrefixesPerNode)
		}
	}
	return nil
}

func listAppliesToNode(l store.IPList, nodeID int64) bool {
	if l.AllNodes {
		return true
	}
	for _, nid := range l.NodeIDs {
		if nid == nodeID {
			return true
		}
	}
	return false
}

// writeExistingListLocked 要求调用方持有 genMu → gcMu。生成期间名单可能已被删除，
// 故写文件前在 gcMu 内复查。若复查之后才删库，删除方仍须等 gcMu 释放后才能 GC。
func (m *ipListManager) writeExistingListLocked(ctx context.Context, id int64, built *iplist.BuiltList) (bool, error) {
	if _, err := m.store.GetIPList(ctx, id); err != nil {
		return false, err
	}
	return m.files.Write(built.SHA256, built.Body)
}

func (m *ipListManager) gcFiles(ctx context.Context) {
	if m == nil || m.store == nil || m.files == nil {
		return
	}
	m.gcMu.Lock()
	defer m.gcMu.Unlock()
	// 请求取消也可能导致写库失败；独立限时查询所有引用，不能直接删除共享 SHA。
	gcCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	active, err := m.store.ListDistinctIPListSHAs(gcCtx)
	if err != nil {
		m.log.Warn("list referenced ip_list files for GC failed", "err", err)
		return
	}
	m.files.GC(active)
}

func (m *ipListManager) enrichASNNames(l *store.IPList) {
	if l == nil || m == nil || m.ipgeo == nil {
		return
	}
	for i := range l.ASNs {
		if l.ASNs[i].Name == "" {
			l.ASNs[i].Name = m.ipgeo.LookupASNName(l.ASNs[i].ASN)
		}
	}
}

// SchedulePushForList 按名单作用域调度节点下发（只认 allNodes，不把空 nodeIDs 误扩成全部节点）。
func (m *ipListManager) SchedulePushForList(allNodes bool, nodeIDs []int64) {
	if allNodes {
		m.SchedulePushAll()
		return
	}
	if len(nodeIDs) == 0 {
		return
	}
	m.SchedulePushNodes(nodeIDs)
}

// SchedulePushAll 500ms 防抖向全部在线节点下发最新名单清单。
func (m *ipListManager) SchedulePushAll() {
	if m == nil {
		return
	}
	m.pushMu.Lock()
	if m.pushStopped {
		m.pushMu.Unlock()
		return
	}
	m.pushAll = true
	m.armPushTimerLocked()
	m.pushMu.Unlock()
}

// SchedulePushNodes 500ms 防抖向指定节点集合下发最新名单清单。
func (m *ipListManager) SchedulePushNodes(nodeIDs []int64) {
	if m == nil || len(nodeIDs) == 0 {
		return
	}
	m.pushMu.Lock()
	if m.pushStopped {
		m.pushMu.Unlock()
		return
	}
	for _, id := range nodeIDs {
		if id > 0 {
			m.pushNodes[id] = struct{}{}
		}
	}
	m.armPushTimerLocked()
	m.pushMu.Unlock()
}

func (m *ipListManager) armPushTimerLocked() {
	if m.pushTimer != nil {
		return
	}
	d := m.debounce
	if d <= 0 {
		d = ipListPushDebounce
	}
	m.pushTimer = time.AfterFunc(d, func() {
		m.flushScheduledPush()
	})
}

func (m *ipListManager) flushScheduledPush() {
	m.pushMu.Lock()
	all := m.pushAll
	var nids []int64
	if !all {
		nids = make([]int64, 0, len(m.pushNodes))
		for id := range m.pushNodes {
			nids = append(nids, id)
		}
	}
	m.pushAll = false
	clear(m.pushNodes)
	m.pushTimer = nil
	stopped := m.pushStopped
	m.pushMu.Unlock()

	if stopped {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if all {
		m.PushAllNow(ctx)
		return
	}
	m.PushNodesNow(ctx, nids)
}

// PushAllNow 立即向所有在线节点推送名单清单。
func (m *ipListManager) PushAllNow(ctx context.Context) {
	if m == nil || m.hub == nil {
		return
	}
	m.PushNodesNow(ctx, m.hub.OnlineNodeIDs())
}

// PushNodesNow 立即向指定节点集合串行推送名单清单（按节点加锁，先取 revision 再读名单）。
func (m *ipListManager) PushNodesNow(ctx context.Context, nodeIDs []int64) {
	if m == nil || m.hub == nil || m.store == nil || len(nodeIDs) == 0 {
		return
	}
	seen := make(map[int64]struct{}, len(nodeIDs))
	for _, nid := range nodeIDs {
		if nid <= 0 {
			continue
		}
		if _, dup := seen[nid]; dup {
			continue
		}
		seen[nid] = struct{}{}
		m.pushSingleNode(ctx, nid)
	}
}

func (m *ipListManager) pushSingleNode(ctx context.Context, nodeID int64) {
	mu := m.nodeLock(nodeID)
	mu.Lock()
	defer mu.Unlock()

	node, err := m.store.GetNode(ctx, nodeID)
	if err != nil || !node.Enabled {
		return
	}

	rev := m.nextRevision(ctx)
	lists, err := m.store.ListActiveIPListsForNode(ctx, nodeID)
	if err != nil {
		m.log.Warn("load active ip_lists for node failed", "node_id", nodeID, "err", err)
		return
	}

	specs := make([]wire.IPListSpec, 0, len(lists))
	totalCount := 0
	for _, l := range lists {
		cnt := l.PrefixCountV4 + l.PrefixCountV6
		if cnt <= 0 || l.SHA256 == "" {
			continue
		}
		if totalCount+cnt > iplist.MaxPrefixesPerNode {
			m.log.Warn("skip ip_list exceeding per-node cap", "node_id", nodeID, "list_id", l.ID, "total", totalCount, "add", cnt)
			continue
		}
		totalCount += cnt
		specs = append(specs, wire.IPListSpec{
			ID:      l.ID,
			SHA256:  l.SHA256,
			Count:   cnt,
			Observe: l.Action == store.IPListActionObserve,
		})
	}

	m.statusMu.Lock()
	m.targetRevision[nodeID] = rev
	m.statusMu.Unlock()

	apply := wire.IPListApply{
		Revision: rev,
		Lists:    specs,
	}
	if err := m.hub.Send(nodeID, wire.TypeIPListApply, apply); err != nil {
		m.log.Warn("send ip_list.apply failed", "node_id", nodeID, "rev", rev, "err", err)
	}
}

// OnNodeOnline 节点上线时立即补发一次最新名单清单。
func (m *ipListManager) OnNodeOnline(ctx context.Context, nodeID int64) {
	if m == nil || nodeID <= 0 {
		return
	}
	m.PushNodesNow(ctx, []int64{nodeID})
}

// IsSHAAssignedToNode 判断指定 sha256 是否属于当前分配给该节点的活跃名单。
func (m *ipListManager) IsSHAAssignedToNode(ctx context.Context, nodeID int64, sha string) bool {
	if m == nil || m.store == nil || nodeID <= 0 || !iplist.IsValidSHA256(sha) {
		return false
	}
	lists, err := m.store.ListActiveIPListsForNode(ctx, nodeID)
	if err != nil {
		return false
	}
	for _, l := range lists {
		if l.SHA256 == sha {
			return true
		}
	}
	return false
}

// HandleReport 处理 Agent 上报的 ip_list.report：更新节点状态并批量累加命中数。
func (m *ipListManager) HandleReport(ctx context.Context, nodeID int64, _ string, rep wire.IPListReport) {
	if m == nil {
		return
	}
	nowUnix := m.now().Unix()
	state := rep.State
	if state != "ok" && state != "userspace_only" && state != "error" {
		state = "ok"
	}
	errMsg := truncateRunes(rep.Error, 300)

	m.statusMu.Lock()
	m.nodeReports[nodeID] = ipListNodeReportState{
		State:     state,
		Error:     errMsg,
		Revision:  rep.Revision,
		UpdatedAt: nowUnix,
	}
	m.statusMu.Unlock()

	if len(rep.Hits) > 0 && m.store != nil {
		deltas := make([]store.IPListHitDelta, 0, len(rep.Hits))
		for _, h := range rep.Hits {
			if h.ListID <= 0 || (h.Count <= 0 && h.Packets <= 0) {
				continue
			}
			lastSeen := h.LastSeen
			if lastSeen <= 0 {
				lastSeen = nowUnix
			}
			deltas = append(deltas, store.IPListHitDelta{
				ListID:   h.ListID,
				Count:    h.Count,
				Packets:  h.Packets,
				LastSeen: lastSeen,
			})
		}
		if len(deltas) > 0 {
			if err := m.store.AddIPListHitsBatch(ctx, deltas); err != nil {
				m.log.Warn("add ip_list hits failed", "node_id", nodeID, "err", err)
			}
		}
	}
}

// ListNodeStatuses 返回全部节点的名单生效状态，供 GET /api/ip-lists/nodes 使用。
func (m *ipListManager) ListNodeStatuses(ctx context.Context) ([]IPListNodeStatus, error) {
	nodes, err := m.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	m.statusMu.RLock()
	reports := make(map[int64]ipListNodeReportState, len(m.nodeReports))
	for k, v := range m.nodeReports {
		reports[k] = v
	}
	targets := make(map[int64]int64, len(m.targetRevision))
	for k, v := range m.targetRevision {
		targets[k] = v
	}
	m.statusMu.RUnlock()

	onlineSet := make(map[int64]bool)
	if m.hub != nil {
		for _, nid := range m.hub.OnlineNodeIDs() {
			onlineSet[nid] = true
		}
	}

	out := make([]IPListNodeStatus, 0, len(nodes))
	for _, n := range nodes {
		online := onlineSet[n.ID]
		rep, hasRep := reports[n.ID]
		targetRev := targets[n.ID]

		state := "pending"
		errMsg := ""
		if hasRep {
			if rep.State == "error" {
				state = "error"
				errMsg = rep.Error
			} else if targetRev == 0 || rep.Revision >= targetRev {
				state = rep.State
				errMsg = rep.Error
			} else {
				state = "pending"
			}
		}

		out = append(out, IPListNodeStatus{
			NodeID:         n.ID,
			NodeName:       n.Name,
			Online:         online,
			State:          state,
			Error:          errMsg,
			Revision:       rep.Revision,
			TargetRevision: targetRev,
			UpdatedAt:      rep.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out, nil
}
