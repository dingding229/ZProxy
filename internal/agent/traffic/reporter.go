// Package traffic 管理 Agent 流量增量的磁盘持久化（WAL 分段追加 + 周期压缩）、分批、时间桶队列、平滑升级交接、重发与确认清理。
package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const (
	// DefaultMaxBackfillAge 是 Agent 本地离线补报的最长保留窗口（7 天），
	// 严格不超过主控 H13 持久化历史授权窗口（8 天），避免超期离线队列被主控拒绝或污染当前账期（M15）。
	DefaultMaxBackfillAge = 7 * 24 * time.Hour
	// DefaultMaxNackRetries 是不可再拆分批次收到 traffic.nack 后的最大重试次数，超过后隔离至 rejected 文件（R-07）。
	DefaultMaxNackRetries = 3
	// DefaultWALCompactOps / DefaultWALCompactBytes 控制增量 WAL 触发全量 checkpoint 压缩的阈值（R-09）。
	DefaultWALCompactOps   = 120
	DefaultWALCompactBytes = 4 * 1024 * 1024
)

// NackResult 描述 NackResplitEx 的处理结果（R-07）。
type NackResult struct {
	Split        bool
	Quarantined  bool
	RejectedPath string
	Retries      int
	Backoff      time.Duration
}

// Option 配置 Reporter 行为（用于测试与升级世代隔离）。
type Option func(*Reporter)

func WithNow(now func() time.Time) Option {
	return func(r *Reporter) {
		if now != nil {
			r.now = now
		}
	}
}

func WithBatchLimits(lim BatchLimits) Option {
	return func(r *Reporter) {
		r.limits = lim.normalized()
	}
}

func WithMaxQueuedBatches(n int) Option {
	return func(r *Reporter) {
		if n >= 2 {
			r.maxQueued = n
		}
	}
}

func WithMaxBackfillAge(d time.Duration) Option {
	return func(r *Reporter) {
		if d > 0 {
			r.maxBackfillAge = d
		}
	}
}

func WithMaxNackRetries(n int) Option {
	return func(r *Reporter) {
		if n >= 1 {
			r.maxNackRetries = n
		}
	}
}

func WithWALCompactThresholds(ops, bytes int) Option {
	return func(r *Reporter) {
		if ops >= 1 {
			r.walCompactOps = ops
		}
		if bytes >= 1 {
			r.walCompactBytes = bytes
		}
	}
}

func WithGenID(id string) Option {
	return func(r *Reporter) {
		if id != "" {
			r.genID = id
		}
	}
}

func WithPID(pid int) Option {
	return func(r *Reporter) {
		if pid > 0 {
			r.pid = pid
		}
	}
}

// WithCrashHook 仅供测试注入磁盘步骤间的模拟崩溃点（生产环境为 nil，零开销）。
func WithCrashHook(fn func(point string) error) Option {
	return func(r *Reporter) {
		r.crashHook = fn
	}
}

const maxAdoptedHashHistory = 64

type Reporter struct {
	legacyPath      string // 兼容旧版 traffic-pending.json 路径（空表示纯内存模式）
	spoolDir        string // 每代独立 spool 目录：<dataDir>/traffic-spool
	genID           string
	pid             int // 仅用于日志与诊断，不用于进程存活判定
	now             func() time.Time
	limits          BatchLimits
	maxQueued       int
	maxBackfillAge  time.Duration
	maxNackRetries  int
	walCompactOps   int
	walCompactBytes int
	crashHook       func(point string) error

	mu                 sync.Mutex
	lockFile           *os.File       // 当前世代独占 flock(LOCK_EX|LOCK_NB) 句柄，持有至 Close/退出
	batches            []trafficBatch // FIFO 队头内存窗口：严格按 Seq 递增；batches[0] 在途期间（headSent=true）不可变且不被前置插入
	spillFiles         []string       // N23：超出 maxQueued 时落盘的有序分段文件名列表（位于 spoolDir）
	tailBatches        []trafficBatch // N23：存在 spillFiles 时的尾部内存缓冲窗口（严格晚于 spillFiles）
	spillCounter       uint64
	headSent           bool
	headNackCount      int
	lastSeq            uint64
	walEpoch           uint64 // 当前 checkpoint 代号，所有后续 WAL 追加携带该 Epoch（R2-01）
	walLSN             uint64 // 单调递增 WAL 日志序号，checkpoint 记录已包含的 LastLSN（R2-01）
	adoptedTransferIDs []string
	adoptedTransferSet map[string]struct{}
	adoptedHashes      []string
	adoptedSet         map[string]struct{}
	hasCheckpoint  bool
	walOps         int
	walBytes       int
	walCompactions uint64
	degraded       bool
	lastPersistErr error
	needReload     bool
	corruptQuarant []string
	expiredBatches uint64
	expiredBytes   uint64
}

func NewReporter(pendingPath string, opts ...Option) (*Reporter, error) {
	r := newReporterSkeleton(pendingPath, opts...)
	if err := r.loadInitialLocked(); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}

// HasPending 返回当前是否存在尚未被主控 ACK 的在途或排队流量批次（含磁盘溢出分段）。
func (r *Reporter) HasPending() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	has := len(r.batches) > 0 || len(r.spillFiles) > 0 || len(r.tailBatches) > 0
	r.mu.Unlock()
	return has
}

func NewReporterWithNow(pendingPath string, now func() time.Time) (*Reporter, error) {
	return NewReporter(pendingPath, WithNow(now))
}

// NewDegradedReporter 在启动遇到临时 I/O 错误时创建保留目标磁盘路径的降级 Reporter（M30）：
// 不退化为无路径内存模式，后续每次采集/ACK 自动重试补读与落盘，I/O 恢复后自动退出降级。
func NewDegradedReporter(pendingPath string, initErr error, opts ...Option) *Reporter {
	r := newReporterSkeleton(pendingPath, opts...)
	r.degraded = true
	r.lastPersistErr = initErr
	r.needReload = true
	return r
}

func newReporterSkeleton(pendingPath string, opts ...Option) *Reporter {
	r := &Reporter{
		legacyPath:      pendingPath,
		now:             time.Now,
		pid:             os.Getpid(),
		limits:          DefaultBatchLimits(),
		maxQueued:       DefaultMaxQueuedBatches,
		maxBackfillAge:  DefaultMaxBackfillAge,
		maxNackRetries:  DefaultMaxNackRetries,
		walCompactOps:   DefaultWALCompactOps,
		walCompactBytes: DefaultWALCompactBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	if pendingPath != "" {
		r.spoolDir = filepath.Join(filepath.Dir(pendingPath), "traffic-spool")
	}
	if r.genID == "" {
		r.genID = nextGenID(r.now(), r.pid)
	}
	return r
}

func (r *Reporter) GenID() string { return r.genID }

func (r *Reporter) SpoolDir() string { return r.spoolDir }

func (r *Reporter) ActiveFilePath() string {
	if r.spoolDir == "" {
		return ""
	}
	return filepath.Join(r.spoolDir, "active-"+r.genID+".json")
}

func (r *Reporter) ActiveWALPath() string {
	return walFilePathForActive(r.ActiveFilePath())
}

func (r *Reporter) ActiveLockPath() string {
	return lockFilePathForActive(r.ActiveFilePath())
}

func (r *Reporter) legacyLastSeqPath() string {
	if r.legacyPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(r.legacyPath), "traffic-last-seq")
}

// Close 同步水位到旧版 traffic-last-seq 并释放当前世代持有的 flock 锁句柄（不删除 active 文件）。
func (r *Reporter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastSeq > 0 && r.legacyLastSeqPath() != "" {
		_ = writeLegacyLastSeq(r.legacyLastSeqPath(), r.lastSeq)
	}
	if r.lockFile != nil {
		releaseSpoolLock(r.lockFile, "")
		r.lockFile = nil
	}
	return nil
}

func (r *Reporter) ensureOwnLockLocked() error {
	if r.spoolDir == "" || r.lockFile != nil {
		return nil
	}
	f, acquired, err := acquireSpoolLock(r.ActiveLockPath())
	if err != nil {
		return err
	}
	if !acquired {
		return fmt.Errorf("traffic: active spool lock already held: %s", filepath.Base(r.ActiveLockPath()))
	}
	r.lockFile = f
	return nil
}

// Degraded 返回 Reporter 当前是否处于磁盘持久化降级状态（M30 可观测性）。
func (r *Reporter) Degraded() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.degraded
}

// LastPersistErr 返回最近一次持久化或加载错误（恢复后为 nil）。
func (r *Reporter) LastPersistErr() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastPersistErr
}

// QueueLen 返回当前常驻内存的未确认批次数（N23：受 maxQueued 硬上限约束）。
func (r *Reporter) QueueLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.batches) + len(r.tailBatches)
}

// SpillFileCount 返回当前溢出落盘的分段文件数（N23）。
func (r *Reporter) SpillFileCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.spillFiles)
}

// LastSeq 返回当前已分配/已确认的最大序号水位。
func (r *Reporter) LastSeq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastSeq
}

// CheckLiveSpoolLock 检查 spoolDir 中是否存在被存活 Agent 进程持有的 active-*.lock（N15 离线导出前防并发破坏）。
func CheckLiveSpoolLock(pendingPath string) (string, error) {
	if pendingPath == "" {
		return "", nil
	}
	spoolDir := filepath.Join(filepath.Dir(pendingPath), "traffic-spool")
	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("traffic: scan spool dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".lock") {
			full := filepath.Join(spoolDir, name)
			lk, acquired, err := acquireSpoolLock(full)
			if err != nil {
				return "", err
			}
			if !acquired {
				return name, nil
			}
			releaseSpoolLock(lk, "")
		}
	}
	return "", nil
}

// WALStats 返回当前 WAL 增量日志的写入次数、字节数与累计 checkpoint 压缩次数（R-09 可观测性）。
func (r *Reporter) WALStats() (ops int, bytes int, compactions uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.walOps, r.walBytes, r.walCompactions
}

// ExpiredStats 返回因超过最长补报窗口（默认 7 天）被淘汰的批次数与总字节数。
func (r *Reporter) ExpiredStats() (batches uint64, bytes uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.expiredBatches, r.expiredBytes
}

func (r *Reporter) pruneExpiredLocked(now time.Time) (bool, int64) {
	if r.maxBackfillAge <= 0 || len(r.batches) == 0 {
		return false, 0
	}
	cutoff := now.Unix() - int64(r.maxBackfillAge.Seconds())
	kept := r.batches[:0]
	pruned := false
	headRemoved := false
	for i, b := range r.batches {
		if b.Time > 0 && b.Time < cutoff {
			if i == 0 {
				headRemoved = true
			}
			r.expiredBatches++
			for _, it := range b.Items {
				r.expiredBytes += it.Up + it.Down
			}
			for _, ft := range b.Forwards {
				r.expiredBytes += ft.Up + ft.Down
			}
			pruned = true
			continue
		}
		kept = append(kept, b)
	}
	if pruned {
		r.batches = append([]trafficBatch(nil), kept...)
		if headRemoved {
			r.headSent = false
			r.headNackCount = 0
		}
	}
	return pruned, cutoff
}

func (r *Reporter) maybeCrash(point string) error {
	if r.crashHook != nil {
		return r.crashHook(point)
	}
	return nil
}

func (r *Reporter) hasAdoptedHashLocked(h string) bool {
	if h == "" || len(r.adoptedSet) == 0 {
		return false
	}
	_, ok := r.adoptedSet[h]
	return ok
}

func (r *Reporter) recordAdoptedHashLocked(h string) {
	if h == "" {
		return
	}
	if r.adoptedSet == nil {
		r.adoptedSet = make(map[string]struct{}, 8)
	}
	if _, exists := r.adoptedSet[h]; exists {
		return
	}
	r.adoptedHashes = append(r.adoptedHashes, h)
	r.adoptedSet[h] = struct{}{}
	if len(r.adoptedHashes) > maxAdoptedHashHistory {
		drop := r.adoptedHashes[0]
		r.adoptedHashes = r.adoptedHashes[1:]
		delete(r.adoptedSet, drop)
	}
}

func (r *Reporter) mergeAdoptedHashesLocked(hashes []string) {
	for _, h := range hashes {
		r.recordAdoptedHashLocked(h)
	}
}

func (r *Reporter) hasAdoptedTransferIDLocked(id string) bool {
	if id == "" || r.adoptedTransferSet == nil {
		return false
	}
	_, ok := r.adoptedTransferSet[id]
	return ok
}

func (r *Reporter) recordAdoptedTransferIDLocked(id string) {
	if id == "" {
		return
	}
	if r.adoptedTransferSet == nil {
		r.adoptedTransferSet = make(map[string]struct{}, 8)
	}
	if _, exists := r.adoptedTransferSet[id]; exists {
		return
	}
	r.adoptedTransferIDs = append(r.adoptedTransferIDs, id)
	r.adoptedTransferSet[id] = struct{}{}
	if len(r.adoptedTransferIDs) > maxAdoptedHashHistory {
		drop := r.adoptedTransferIDs[0]
		r.adoptedTransferIDs = r.adoptedTransferIDs[1:]
		delete(r.adoptedTransferSet, drop)
	}
}

func (r *Reporter) mergeAdoptedTransferIDsLocked(ids []string) {
	for _, id := range ids {
		r.recordAdoptedTransferIDLocked(id)
	}
}

type reporterSnapshot struct {
	batches            []trafficBatch
	spillFiles         []string
	tailBatches        []trafficBatch
	lastSeq            uint64
	headSent           bool
	headNackCount      int
	adoptedTransferIDs []string
	adoptedHashes      []string
}

func (r *Reporter) snapshotMemoryLocked() reporterSnapshot {
	batchesCopy := make([]trafficBatch, len(r.batches))
	for i := range r.batches {
		batchesCopy[i] = r.batches[i].clone()
	}
	tailCopy := make([]trafficBatch, len(r.tailBatches))
	for i := range r.tailBatches {
		tailCopy[i] = r.tailBatches[i].clone()
	}
	return reporterSnapshot{
		batches:            batchesCopy,
		spillFiles:         append([]string(nil), r.spillFiles...),
		tailBatches:        tailCopy,
		lastSeq:            r.lastSeq,
		headSent:           r.headSent,
		headNackCount:      r.headNackCount,
		adoptedTransferIDs: append([]string(nil), r.adoptedTransferIDs...),
		adoptedHashes:      append([]string(nil), r.adoptedHashes...),
	}
}

func (r *Reporter) restoreMemoryLocked(snap reporterSnapshot) {
	r.batches = snap.batches
	r.spillFiles = snap.spillFiles
	r.tailBatches = snap.tailBatches
	r.lastSeq = snap.lastSeq
	r.headSent = snap.headSent
	r.headNackCount = snap.headNackCount
	r.adoptedTransferIDs = snap.adoptedTransferIDs
	r.adoptedTransferSet = make(map[string]struct{}, len(snap.adoptedTransferIDs))
	for _, id := range snap.adoptedTransferIDs {
		r.adoptedTransferSet[id] = struct{}{}
	}
	r.adoptedHashes = snap.adoptedHashes
	r.adoptedSet = make(map[string]struct{}, len(snap.adoptedHashes))
	for _, h := range snap.adoptedHashes {
		r.adoptedSet[h] = struct{}{}
	}
}

// ensureSeqMonotonicLocked 保证队列满足严格单调递增不变量：batches[0].Seq < batches[1].Seq < ... <= lastSeq（R-01/R-05）。
// startIdx 通常为 1（保持在途 batches[0] 不可变），或在无在途批次时为 0。
func (r *Reporter) ensureSeqMonotonicLocked(startIdx int, now time.Time) {
	if len(r.batches) == 0 {
		return
	}
	if startIdx < 0 {
		startIdx = 0
	}
	if startIdx == 0 {
		if r.batches[0].Seq == 0 {
			seq := r.nextSeqLocked(now)
			r.batches[0].Seq = seq
			r.lastSeq = seq
		} else if r.batches[0].Seq > r.lastSeq {
			r.lastSeq = r.batches[0].Seq
		}
		startIdx = 1
	}
	for i := startIdx; i < len(r.batches); i++ {
		if r.batches[i].Seq <= r.batches[i-1].Seq {
			seq := r.nextSeqLocked(now)
			if seq <= r.batches[i-1].Seq {
				seq = r.batches[i-1].Seq + 1
			}
			r.batches[i].Seq = seq
		}
		if r.batches[i].Seq > r.lastSeq {
			r.lastSeq = r.batches[i].Seq
		}
	}
}

func (r *Reporter) loadInitialLocked() error {
	if r.spoolDir == "" {
		return nil
	}
	if err := os.MkdirAll(r.spoolDir, 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir spool dir: %w", err)
	}
	if err := r.ensureOwnLockLocked(); err != nil {
		return err
	}

	type heldLock struct {
		f    *os.File
		path string
	}
	var acquiredLocks []heldLock
	releaseUncommitted := true
	defer func() {
		if releaseUncommitted {
			for _, lk := range acquiredLocks {
				releaseSpoolLock(lk.f, "")
			}
		}
	}()

	var toRemove []string
	var adopted bool

	// 1. 读取旧版 traffic-last-seq（若存在；不再删除它，持续同步维护以兼容降级 R-06）
	if seq, err := readLegacyLastSeq(r.legacyLastSeqPath()); err != nil {
		return err
	} else if seq > r.lastSeq {
		r.lastSeq = seq
		adopted = true
	}

	// 2. 扫描 spoolDir 中已退出的旧世代 active-*.json/.wal 以及所有 handoff-*.json
	entries, err := os.ReadDir(r.spoolDir)
	if err != nil {
		return fmt.Errorf("traffic: read spool dir: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var preHandoffs []string
	var drainHandoffs []string
	otherActiveSet := make(map[string]struct{})
	myActiveName := "active-" + r.genID + ".json"
	myWALName := "active-" + r.genID + ".wal"

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		full := filepath.Join(r.spoolDir, name)
		switch {
		case strings.HasPrefix(name, "handoff-") && strings.HasSuffix(name, "-pre.json"):
			preHandoffs = append(preHandoffs, full)
		case strings.HasPrefix(name, "handoff-") && strings.HasSuffix(name, ".json"):
			drainHandoffs = append(drainHandoffs, full)
		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".json") && name != myActiveName:
			otherActiveSet[full] = struct{}{}
		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".wal") && name != myWALName:
			jsonPath := strings.TrimSuffix(full, ".wal") + ".json"
			otherActiveSet[jsonPath] = struct{}{}
		}
	}
	otherActives := make([]string, 0, len(otherActiveSet))
	for p := range otherActiveSet {
		otherActives = append(otherActives, p)
	}
	sort.Strings(otherActives)

	// 预读 drain-handoff，识别其取代的 active-<gen>（防止 SealDrainHandoff 写完后、删 active 前崩溃导致重复接管）
	type loadedHandoff struct {
		path string
		sf   spoolFile
		hash string
	}
	loadedDrains := make([]loadedHandoff, 0, len(drainHandoffs))
	supersededGens := make(map[string]struct{})
	for _, p := range drainHandoffs {
		sf, hash, err := readSpoolFileWithHash(p)
		if err != nil {
			return err
		}
		if sf.SupersedesGen != "" {
			supersededGens[sf.SupersedesGen] = struct{}{}
		}
		loadedDrains = append(loadedDrains, loadedHandoff{path: p, sf: sf, hash: hash})
	}

	// 先读取 pre-handoff（保留原在途 Seq 排在队首）
	for _, p := range preHandoffs {
		sf, hash, err := readSpoolFileWithHash(p)
		if err != nil {
			return err
		}
		r.mergeAdoptedTransferIDsLocked(sf.AdoptedTransferIDs)
		r.mergeAdoptedHashesLocked(sf.AdoptedHashes)
		alreadyAdopted := (sf.TransferID != "" && r.hasAdoptedTransferIDLocked(sf.TransferID)) || r.hasAdoptedHashLocked(hash)
		if !alreadyAdopted {
			r.adoptSpoolFileLocked(sf, true)
			r.recordAdoptedTransferIDLocked(sf.TransferID)
			r.recordAdoptedHashLocked(hash)
		}
		toRemove = append(toRemove, p)
		adopted = true
	}

	// 再通过 flock(LOCK_EX|LOCK_NB) 判定其他 active-*.json/.wal 持有者是否已退出（不受 PID 复用影响）
	for _, p := range otherActives {
		lockPath := lockFilePathForActive(p)
		lk, acquired, err := acquireSpoolLock(lockPath)
		if err != nil {
			return err
		}
		if !acquired {
			continue
		}
		acquiredLocks = append(acquiredLocks, heldLock{f: lk, path: lockPath})
		base := filepath.Base(p)
		activeGen := strings.TrimSuffix(strings.TrimPrefix(base, "active-"), ".json")
		if _, superseded := supersededGens[activeGen]; superseded {
			toRemove = append(toRemove, p, walFilePathForActive(p))
			adopted = true
			continue
		}
		sf, hash, err := readSpoolWithWALAndHash(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		r.mergeAdoptedTransferIDsLocked(sf.AdoptedTransferIDs)
		r.mergeAdoptedHashesLocked(sf.AdoptedHashes)
		alreadyAdopted := (sf.TransferID != "" && r.hasAdoptedTransferIDLocked(sf.TransferID)) || r.hasAdoptedHashLocked(hash)
		if !alreadyAdopted {
			r.adoptSpoolFileLocked(sf, false)
			r.recordAdoptedTransferIDLocked(sf.TransferID)
			r.recordAdoptedHashLocked(hash)
		}
		toRemove = append(toRemove, p, walFilePathForActive(p))
		adopted = true
	}

	// 再读取 drain-handoff（排空尾批，分配新 Seq）
	for _, d := range loadedDrains {
		r.mergeAdoptedTransferIDsLocked(d.sf.AdoptedTransferIDs)
		r.mergeAdoptedHashesLocked(d.sf.AdoptedHashes)
		alreadyAdopted := (d.sf.TransferID != "" && r.hasAdoptedTransferIDLocked(d.sf.TransferID)) || r.hasAdoptedHashLocked(d.hash)
		if !alreadyAdopted {
			r.adoptSpoolFileLocked(d.sf, false)
			r.recordAdoptedTransferIDLocked(d.sf.TransferID)
			r.recordAdoptedHashLocked(d.hash)
		}
		toRemove = append(toRemove, d.path)
		adopted = true
	}

	// 3. 兼容旧版 traffic-pending.json（若存在）
	if r.legacyPath != "" {
		if st, hash, err := readLegacyPendingFileWithHash(r.legacyPath); err == nil {
			if !r.hasAdoptedHashLocked(hash) {
				r.adoptLegacyPendingLocked(st)
				r.recordAdoptedHashLocked(hash)
			}
			toRemove = append(toRemove, r.legacyPath)
			adopted = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	if adopted {
		if err := r.persistCheckpointLocked(); err != nil {
			return err
		}
		if err := r.maybeCrash("after_adopt_checkpoint_before_source_remove"); err != nil {
			return err
		}
		releaseUncommitted = false
		for _, p := range toRemove {
			_ = os.Remove(p)
		}
		if err := r.maybeCrash("after_adopt_source_remove_before_lock_release"); err != nil {
			return err
		}
		for _, lk := range acquiredLocks {
			releaseSpoolLock(lk.f, lk.path)
		}
		if err := syncDir(r.spoolDir); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reporter) adoptSpoolFileLocked(sf spoolFile, prependPre bool) {
	now := r.now()
	if sf.LastSeq > r.lastSeq {
		r.lastSeq = sf.LastSeq
	}
	existingSeqs := make(map[uint64]struct{}, len(r.batches))
	for _, eb := range r.batches {
		if eb.Seq > 0 {
			existingSeqs[eb.Seq] = struct{}{}
		}
	}
	var imported []trafficBatch
	for _, b := range sf.Batches {
		if !b.hasData() {
			continue
		}
		if sf.Unsent {
			// 父进程排空尾批从未发往主控，必须分配严格大于当前 lastSeq 的新 Seq（H07）
			for _, sub := range splitBatch(b, r.limits) {
				sub.Seq = r.nextSeqLocked(now)
				r.lastSeq = sub.Seq
				imported = append(imported, sub)
			}
			continue
		}
		if b.Seq > 0 {
			// 防止 SealPreSwitchover 写完 pre-handoff 后、清空 active 前崩溃，重启同时接管两者时同一 Seq 被重排导致双倍计费。
			if _, dup := existingSeqs[b.Seq]; dup {
				continue
			}
			existingSeqs[b.Seq] = struct{}{}
		}
		if b.Seq == 0 {
			b.Seq = r.nextSeqLocked(now)
			r.lastSeq = b.Seq
		} else if b.Seq > r.lastSeq {
			r.lastSeq = b.Seq
		}
		imported = append(imported, b)
	}
	if len(imported) == 0 {
		return
	}

	// R-05：严格维护「队列 Seq 单调递增」且「已发在途 batches[0] 绝不被前置插入」不变量。
	if len(r.batches) == 0 {
		sort.SliceStable(imported, func(i, j int) bool { return imported[i].Seq < imported[j].Seq })
		r.batches = imported
		r.ensureSeqMonotonicLocked(0, now)
	} else if !r.headSent && !sf.Unsent {
		// 尚未发送任何队头批次：按 Seq 升序归并，保留历史原 Seq 避免主控重复入账或丢旧 Seq
		combined := make([]trafficBatch, 0, len(r.batches)+len(imported))
		if prependPre {
			combined = append(combined, imported...)
			combined = append(combined, r.batches...)
		} else {
			combined = append(combined, r.batches...)
			combined = append(combined, imported...)
		}
		sort.SliceStable(combined, func(i, j int) bool { return combined[i].Seq < combined[j].Seq })
		r.batches = combined
		r.ensureSeqMonotonicLocked(0, now)
	} else {
		// batches[0] 已在途（headSent=true）或 imported 为 Unsent：绝不插到 batches[0] 之前，追加到尾部并确保 Seq 严格递增
		r.batches = append(r.batches, imported...)
		r.ensureSeqMonotonicLocked(1, now)
	}

	if len(sf.SpillFiles) > 0 {
		for _, fn := range sf.SpillFiles {
			if fn != "" {
				r.spillFiles = append(r.spillFiles, fn)
			}
		}
	}
	if len(sf.TailBatches) > 0 {
		for _, tb := range sf.TailBatches {
			if tb.hasData() {
				if tb.Seq > r.lastSeq {
					r.lastSeq = tb.Seq
				}
				if len(r.spillFiles) > 0 {
					r.tailBatches = append(r.tailBatches, tb)
				} else {
					r.batches = append(r.batches, tb)
				}
			}
		}
	}
	if coalesced, changed := coalesceTailBatches(r.batches, r.maxQueued, r.limits); changed {
		r.batches = coalesced
		r.ensureSeqMonotonicLocked(1, now)
	}
}

// adoptLegacyPendingLocked 兼容旧版 0.0.15/0.0.16 的 traffic-pending.json：
// 保留主批次原 st.Seq（防止旧父已入账未收 ACK 时重复计费，R-04），仅对未发送的 st.Buffered 分配新 Seq。
func (r *Reporter) adoptLegacyPendingLocked(st *legacyPendingState) {
	if st == nil {
		return
	}
	if st.hasData() {
		r.adoptSpoolFileLocked(spoolFile{
			Version: spoolSchemaVersion,
			LastSeq: st.Seq,
			Unsent:  false,
			Batches: []trafficBatch{{
				Seq:               st.Seq,
				Time:              st.Time,
				Items:             st.Items,
				Forwards:          st.Forwards,
				ConnEvents:        st.ConnEvents,
				ConnEventsDropped: st.ConnEventsDropped,
				Outbounds:         st.Outbounds,
				RuleHits:          st.RuleHits,
			}},
		}, false)
	}
	if st.Buffered != nil && st.Buffered.hasData() {
		r.adoptSpoolFileLocked(spoolFile{
			Version: spoolSchemaVersion,
			Unsent:  true,
			Batches: []trafficBatch{{
				Time:              st.Buffered.Time,
				Items:             st.Buffered.Items,
				Forwards:          st.Buffered.Forwards,
				ConnEvents:        st.Buffered.ConnEvents,
				ConnEventsDropped: st.Buffered.ConnEventsDropped,
				Outbounds:         st.Buffered.Outbounds,
				RuleHits:          st.Buffered.RuleHits,
			}},
		}, false)
	}
}

// AdoptHandoffs 扫描并接管其他世代写入的 handoff-*.json、遗留 active-*.json/.wal 以及旧版 traffic-pending.json（H07/R-04/R-05）。
func (r *Reporter) AdoptHandoffs() (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.adoptHandoffsLocked()
}

func (r *Reporter) adoptHandoffsLocked() (int, error) {
	if r.spoolDir == "" {
		return 0, nil
	}
	if r.needReload {
		if err := r.loadInitialLocked(); err != nil {
			r.degraded = true
			r.lastPersistErr = err
			return 0, err
		}
		r.needReload = false
	}
	if err := r.ensureOwnLockLocked(); err != nil {
		return 0, err
	}

	entries, err := os.ReadDir(r.spoolDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("traffic: scan spool dir: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	type heldLock struct {
		f    *os.File
		path string
	}
	var acquiredLocks []heldLock
	releaseUncommitted := true
	defer func() {
		if releaseUncommitted {
			for _, lk := range acquiredLocks {
				releaseSpoolLock(lk.f, "")
			}
		}
	}()

	myHandoffPrefix := "handoff-" + r.genID + "-"
	myActiveName := "active-" + r.genID + ".json"
	myWALName := "active-" + r.genID + ".wal"
	myLockName := "active-" + r.genID + ".lock"
	activeSet := make(map[string]bool, len(entries))
	otherActiveSet := make(map[string]struct{})
	var candidateHandoffs []string
	var orphanLocks []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		full := filepath.Join(r.spoolDir, name)
		switch {
		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".json"):
			activeSet[name] = true
			if name != myActiveName {
				otherActiveSet[full] = struct{}{}
			}
		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".wal"):
			jsonName := strings.TrimSuffix(name, ".wal") + ".json"
			activeSet[jsonName] = true
			if name != myWALName {
				otherActiveSet[filepath.Join(r.spoolDir, jsonName)] = struct{}{}
			}
		case strings.HasPrefix(name, "handoff-") && strings.HasSuffix(name, ".json"):
			if !strings.HasPrefix(name, myHandoffPrefix) {
				candidateHandoffs = append(candidateHandoffs, full)
			}
		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".lock") && name != myLockName:
			orphanLocks = append(orphanLocks, full)
		}
	}
	// 清理已无对应 active-*.json 的孤儿锁文件
	for _, lockPath := range orphanLocks {
		jsonName := strings.TrimSuffix(filepath.Base(lockPath), ".lock") + ".json"
		if !activeSet[jsonName] {
			if lk, acquired, err := acquireSpoolLock(lockPath); err == nil && acquired {
				releaseSpoolLock(lk, lockPath)
			}
		}
	}
	hasLegacy := false
	if r.legacyPath != "" {
		if _, err := os.Stat(r.legacyPath); err == nil {
			hasLegacy = true
		}
	}
	// N23 快路径：确认不存在任何可接管源时立即返回，绝不在热路径深拷贝整条内存队列。
	if len(candidateHandoffs) == 0 && len(otherActiveSet) == 0 && !hasLegacy {
		return 0, nil
	}

	// T-02/N23：仅在确实存在可接管候选文件时才建立事务快照；写盘失败完整回滚内存，绝不留脏数据导致 N 倍计费。
	memSnap := r.snapshotMemoryLocked()
	supersededGens := make(map[string]struct{})
	var toRemove []string
	var adoptedFiles int
	for _, full := range candidateHandoffs {
		name := filepath.Base(full)
		sf, hash, err := readSpoolFileWithHash(full)
		if err != nil {
			if errors.Is(err, ErrCorruptSpool) {
				if q := quarantineCorruptFile(full, r.now()); q != "" {
					r.corruptQuarant = append(r.corruptQuarant, q)
				}
				continue
			}
			r.restoreMemoryLocked(memSnap)
			return 0, err
		}
		if sf.SupersedesGen != "" {
			supersededGens[sf.SupersedesGen] = struct{}{}
		}
		r.mergeAdoptedTransferIDsLocked(sf.AdoptedTransferIDs)
		r.mergeAdoptedHashesLocked(sf.AdoptedHashes)
		alreadyAdopted := (sf.TransferID != "" && r.hasAdoptedTransferIDLocked(sf.TransferID)) || r.hasAdoptedHashLocked(hash)
		if !alreadyAdopted {
			r.adoptSpoolFileLocked(sf, strings.HasSuffix(name, "-pre.json"))
			r.recordAdoptedTransferIDLocked(sf.TransferID)
			r.recordAdoptedHashLocked(hash)
		}
		toRemove = append(toRemove, full)
		adoptedFiles++
	}

	otherActives := make([]string, 0, len(otherActiveSet))
	for p := range otherActiveSet {
		otherActives = append(otherActives, p)
	}
	sort.Strings(otherActives)
	for _, full := range otherActives {
		// 运行期周期性扫描遗留 active-*.json/.wal：通过 flock(LOCK_EX|LOCK_NB) 判定原持有者已死则立即接管。
		lockPath := lockFilePathForActive(full)
		lk, acquired, err := acquireSpoolLock(lockPath)
		if err != nil || !acquired {
			continue
		}
		base := filepath.Base(full)
		activeGen := strings.TrimSuffix(strings.TrimPrefix(base, "active-"), ".json")
		if _, superseded := supersededGens[activeGen]; superseded {
			acquiredLocks = append(acquiredLocks, heldLock{f: lk, path: lockPath})
			toRemove = append(toRemove, full, walFilePathForActive(full))
			adoptedFiles++
			continue
		}
		sf, hash, err := readSpoolWithWALAndHash(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				releaseSpoolLock(lk, lockPath)
				continue
			}
			if errors.Is(err, ErrCorruptSpool) {
				var ce *CorruptSpoolError
				if errors.As(err, &ce) && ce.Path != "" {
					if q := quarantineCorruptFile(ce.Path, r.now()); q != "" {
						r.corruptQuarant = append(r.corruptQuarant, q)
					}
				}
				releaseSpoolLock(lk, lockPath)
				continue
			}
			releaseSpoolLock(lk, "")
			r.restoreMemoryLocked(memSnap)
			return 0, err
		}
		acquiredLocks = append(acquiredLocks, heldLock{f: lk, path: lockPath})
		r.mergeAdoptedTransferIDsLocked(sf.AdoptedTransferIDs)
		r.mergeAdoptedHashesLocked(sf.AdoptedHashes)
		alreadyAdopted := (sf.TransferID != "" && r.hasAdoptedTransferIDLocked(sf.TransferID)) || r.hasAdoptedHashLocked(hash)
		if !alreadyAdopted {
			r.adoptSpoolFileLocked(sf, false)
			r.recordAdoptedTransferIDLocked(sf.TransferID)
			r.recordAdoptedHashLocked(hash)
		}
		toRemove = append(toRemove, full, walFilePathForActive(full))
		adoptedFiles++
	}

	// R-04：兼容旧版 0.0.15/0.0.16 父进程排空后写入的 traffic-pending.json，复用 adoptLegacyPendingLocked 保留原 st.Seq。
	if r.legacyPath != "" {
		if st, hash, err := readLegacyPendingFileWithHash(r.legacyPath); err == nil {
			if !r.hasAdoptedHashLocked(hash) {
				r.adoptLegacyPendingLocked(st)
				r.recordAdoptedHashLocked(hash)
			}
			toRemove = append(toRemove, r.legacyPath)
			adoptedFiles++
		}
	}

	if adoptedFiles > 0 {
		if err := r.persistCheckpointLocked(); err != nil {
			r.restoreMemoryLocked(memSnap)
			return 0, err
		}
		if err := r.maybeCrash("after_adopt_checkpoint_before_source_remove"); err != nil {
			return adoptedFiles, err
		}
		releaseUncommitted = false
		for _, p := range toRemove {
			_ = os.Remove(p)
		}
		if err := r.maybeCrash("after_adopt_source_remove_before_lock_release"); err != nil {
			return adoptedFiles, err
		}
		for _, lk := range acquiredLocks {
			releaseSpoolLock(lk.f, lk.path)
		}
		if err := syncDir(r.spoolDir); err != nil {
			return adoptedFiles, err
		}
	}
	return adoptedFiles, nil
}

// Pending 返回队头尚未收到 ack 的持久化上报（自动接管升级交接与孤儿文件、按需加载溢出分段、淘汰超 7 天过期批次，并标记队头在途）。
func (r *Reporter) Pending(online []wire.OnlineUser) (wire.TrafficReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.adoptHandoffsLocked()
	if len(r.batches) == 0 && (len(r.spillFiles) > 0 || len(r.tailBatches) > 0) {
		_ = r.refillFromSpillLocked()
	}
	if pruned, cutoff := r.pruneExpiredLocked(r.now()); pruned {
		_ = r.persistWALAppendLocked(walEntry{Op: "prune", LastSeq: r.lastSeq, Cutoff: cutoff})
	}
	if len(r.batches) == 0 {
		r.headSent = false
		return wire.TrafficReport{}, false
	}
	r.headSent = true
	return r.batches[0].toWireReport(online), true
}

// CollectAndSave 采集并持久化代理流量快照。
func (r *Reporter) CollectAndSave(snap []stats.Item, online []wire.OnlineUser) (wire.TrafficReport, error) {
	return r.CollectAndSaveAllWithNet(snap, nil, nil, 0, nil, nil, nil, online)
}

// CollectAndSaveFull 同时采集并持久化代理流量、转发流量和转发连接事件。
func (r *Reporter) CollectAndSaveFull(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	online []wire.OnlineUser,
) (wire.TrafficReport, error) {
	return r.CollectAndSaveAllWithNet(snap, forwards, connEvents, dropped, nil, nil, nil, online)
}

// CollectAndSaveAll 同时采集并持久化代理流量、转发、出站流量和规则命中统计。
func (r *Reporter) CollectAndSaveAll(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	online []wire.OnlineUser,
) (wire.TrafficReport, error) {
	return r.CollectAndSaveAllWithNet(snap, forwards, connEvents, dropped, outbounds, ruleHits, nil, online)
}

// CollectAndSaveAllWithNet 同时采集全部计费维度与网卡分时快照（M16），按条数与字节数分批持久化。
func (r *Reporter) CollectAndSaveAllWithNet(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnaps []wire.NetCounterSnapshot,
	online []wire.OnlineUser,
) (wire.TrafficReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, _ = r.adoptHandoffsLocked()
	now := r.now()
	err := r.enqueueAndSaveLocked(now, snap, forwards, connEvents, dropped, outbounds, ruleHits, netSnaps)
	if len(r.batches) == 0 {
		if err != nil {
			return wire.TrafficReport{}, err
		}
		return wire.TrafficReport{
			Seq:    0,
			Time:   now.Unix(),
			Items:  nil,
			Online: online,
		}, nil
	}
	return r.batches[0].toWireReport(online), err
}

// FlushToDisk 在 Agent 优雅退出前把尚未上报的增量写入磁盘。
func (r *Reporter) FlushToDisk(snap []stats.Item) error {
	return r.FlushToDiskAllWithNet(snap, nil, nil, 0, nil, nil, nil)
}

// FlushToDiskFull 在 Agent 优雅退出前把代理与转发增量写入磁盘。
func (r *Reporter) FlushToDiskFull(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
) error {
	return r.FlushToDiskAllWithNet(snap, forwards, connEvents, dropped, nil, nil, nil)
}

// FlushToDiskAll 在 Agent 优雅退出前把全部增量写入磁盘。
func (r *Reporter) FlushToDiskAll(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
) error {
	return r.FlushToDiskAllWithNet(snap, forwards, connEvents, dropped, outbounds, ruleHits, nil)
}

// FlushToDiskAllWithNet 在 Agent 优雅退出前把全部增量（含网卡快照）写入磁盘。
func (r *Reporter) FlushToDiskAllWithNet(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnaps []wire.NetCounterSnapshot,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.enqueueAndSaveLocked(r.now(), snap, forwards, connEvents, dropped, outbounds, ruleHits, netSnaps)
}

// ExportLegacyForDowngrade 在降级回旧版 Agent（0.0.15/0.0.16/0.0.18）前将未确认流量（含溢出分段）与水位写回旧版格式（R-06 / N15）：
// - 写入 traffic-last-seq 保证降级后 seq 严格单调不回退；
// - 若队列非空，将队头写为旧版顶层 pending，其余全部批次聚合写入 Buffered，保存至 traffic-pending.json。
func (r *Reporter) ExportLegacyForDowngrade() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.legacyLastSeqPath() != "" && r.lastSeq > 0 {
		if err := writeLegacyLastSeq(r.legacyLastSeqPath(), r.lastSeq); err != nil {
			return err
		}
	}
	if r.legacyPath == "" {
		return nil
	}
	all := make([]trafficBatch, 0, len(r.batches)+len(r.tailBatches))
	all = append(all, r.batches...)
	for _, fn := range r.spillFiles {
		sf, err := readSpoolFile(filepath.Join(r.spoolDir, fn))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		all = append(all, sf.Batches...)
	}
	all = append(all, r.tailBatches...)
	if len(all) == 0 {
		return nil
	}
	head := all[0]
	st := legacyPendingState{
		Seq:               head.Seq,
		Time:              head.Time,
		Items:             append([]wire.TrafficItem(nil), head.Items...),
		Forwards:          append([]wire.ForwardTraffic(nil), head.Forwards...),
		ConnEvents:        append([]wire.ConnEvent(nil), head.ConnEvents...),
		ConnEventsDropped: head.ConnEventsDropped,
		Outbounds:         append([]wire.OutboundTraffic(nil), head.Outbounds...),
		RuleHits:          append([]wire.RuleHit(nil), head.RuleHits...),
	}
	if len(all) > 1 {
		var (
			bufTime    int64
			bufItems   []wire.TrafficItem
			bufFwds    []wire.ForwardTraffic
			bufEvs     []wire.ConnEvent
			bufDropped uint64
			bufOuts    []wire.OutboundTraffic
			bufHits    []wire.RuleHit
		)
		for _, b := range all[1:] {
			if b.Time > bufTime {
				bufTime = b.Time
			}
			bufItems = mergeWireItemsNoDrop(bufItems, b.Items)
			bufFwds = aggregateForwardsNoDrop(bufFwds, b.Forwards)
			bufEvs, bufDropped = mergeConnEventsBounded(bufEvs, b.ConnEvents, bufDropped+b.ConnEventsDropped, r.limits.MaxConnEvents)
			bufOuts = aggregateOutboundsNoDrop(bufOuts, b.Outbounds)
			bufHits = aggregateRuleHitsNoDrop(bufHits, b.RuleHits)
		}
		st.Buffered = &legacyPendingState{
			Time:              bufTime,
			Items:             bufItems,
			Forwards:          bufFwds,
			ConnEvents:        bufEvs,
			ConnEventsDropped: bufDropped,
			Outbounds:         bufOuts,
			RuleHits:          bufHits,
		}
	}
	return writeLegacyPending(r.legacyPath, st)
}

// CleanSpoolAfterLegacyExport 在离线 --export-legacy-pending 成功导出旧版文件后，
// 清理本代 active/wal/spill 文件并同步目录，确保旧版启动前 traffic-spool/ 干净无残留（N15）。
func (r *Reporter) CleanSpoolAfterLegacyExport() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.spoolDir == "" {
		return nil
	}
	for _, fn := range r.spillFiles {
		_ = os.Remove(filepath.Join(r.spoolDir, fn))
	}
	r.batches = nil
	r.spillFiles = nil
	r.tailBatches = nil
	r.headSent = false
	r.headNackCount = 0
	_ = os.Remove(r.ActiveFilePath())
	_ = os.Remove(r.ActiveWALPath())
	releaseSpoolLock(r.lockFile, r.ActiveLockPath())
	r.lockFile = nil
	return syncDir(r.spoolDir)
}

// SealPreSwitchover 在平滑升级启动子进程前封账当前未确认队列为 handoff-<gen>-pre.json（H07 / N04）。
// 保留队头在途批次的原始 Seq，保证子进程先发旧在途批次且不重复计费。
func (r *Reporter) SealPreSwitchover() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.spoolDir == "" {
		return "", nil
	}
	if len(r.batches) == 0 && len(r.spillFiles) == 0 && len(r.tailBatches) == 0 && r.lastSeq == 0 {
		return "", nil
	}
	handoffPath := filepath.Join(r.spoolDir, "handoff-"+r.genID+"-pre.json")
	sf := spoolFile{
		Version:     spoolSchemaVersion,
		GenID:       r.genID,
		PID:         r.pid,
		LastSeq:     r.lastSeq,
		Unsent:      false,
		TransferID:  "pre-" + r.genID,
		Batches:     append([]trafficBatch(nil), r.batches...),
		SpillFiles:  append([]string(nil), r.spillFiles...),
		TailBatches: append([]trafficBatch(nil), r.tailBatches...),
	}
	if err := writeSpoolFileAtomic(handoffPath, sf); err != nil {
		return "", err
	}
	if err := r.maybeCrash("after_pre_handoff_write_before_parent_clear"); err != nil {
		return handoffPath, err
	}
	r.batches = nil
	r.spillFiles = nil
	r.tailBatches = nil
	r.headSent = false
	r.headNackCount = 0
	if err := r.persistCheckpointLocked(); err != nil {
		return handoffPath, err
	}
	return handoffPath, nil
}

// RecoverPreSwitchover 在平滑升级失败（子进程未 READY）时收回 pre-handoff 文件（H07）。
func (r *Reporter) RecoverPreSwitchover(handoffPath string) error {
	if handoffPath == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sf, err := readSpoolFile(handoffPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	r.adoptSpoolFileLocked(sf, true)
	if err := r.persistCheckpointLocked(); err != nil {
		return err
	}
	_ = os.Remove(handoffPath)
	return syncDir(r.spoolDir)
}

// SealDrainHandoff 在平滑升级父进程排空旧连接后，将排空期间产生的未发送尾批封账交给子进程（H07 / N04）。
// N04：严格区分「可能已发送的既有批次（Seq > 0，含 OpenRC 路径或未调用 SealPreSwitchover 时的队头）」与「确定未发送的新尾批」：
// - 既有批次单独写入 handoff-<gen>-pre.json（Unsent=false，保留原始 Seq 与身份，绝不重新编号）；
// - 新采集的排空尾批写入 handoff-<gen>-drain.json（Unsent=true，由子进程分配新 Seq）；
// - 任一落盘或目录同步失败均直接返回错误，不清理 active 状态。
func (r *Reporter) SealDrainHandoff(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnaps []wire.NetCounterSnapshot,
) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	in := buildInputBatch(now, snap, forwards, connEvents, dropped, outbounds, ruleHits, netSnaps, r.limits)
	var drainSubs []trafficBatch
	if in.hasData() {
		drainSubs = splitBatch(in, r.limits)
	}
	if r.lastSeq > 0 && r.legacyLastSeqPath() != "" {
		if err := writeLegacyLastSeq(r.legacyLastSeqPath(), r.lastSeq); err != nil {
			return "", err
		}
	}
	if r.spoolDir == "" {
		return "", nil
	}

	// 1. 若队列中仍有既有批次（Seq > 0，例如 OpenRC 路径未提前清空），按 Unsent=false 写入 pre-handoff 保留原 Seq（N04）
	var existingSent []trafficBatch
	for _, b := range r.batches {
		if !b.hasData() {
			continue
		}
		if b.Seq > 0 {
			existingSent = append(existingSent, b)
		} else {
			drainSubs = append(drainSubs, b)
		}
	}
	var prePath string
	if len(existingSent) > 0 || len(r.spillFiles) > 0 || len(r.tailBatches) > 0 {
		prePath = filepath.Join(r.spoolDir, "handoff-"+r.genID+"-pre.json")
		preSF := spoolFile{
			Version:       spoolSchemaVersion,
			GenID:         r.genID,
			PID:           r.pid,
			LastSeq:       r.lastSeq,
			Unsent:        false,
			TransferID:    "pre-" + r.genID,
			SupersedesGen: r.genID,
			Batches:       existingSent,
			SpillFiles:    append([]string(nil), r.spillFiles...),
			TailBatches:   append([]trafficBatch(nil), r.tailBatches...),
		}
		if err := writeSpoolFileAtomic(prePath, preSF); err != nil {
			return "", err
		}
	}

	// 2. 确定未发送的新排空尾批按 Unsent=true 写入 drain-handoff
	var handoffPath string
	if len(drainSubs) > 0 {
		handoffPath = filepath.Join(r.spoolDir, "handoff-"+r.genID+"-drain.json")
		drainSF := spoolFile{
			Version:       spoolSchemaVersion,
			GenID:         r.genID,
			PID:           r.pid,
			LastSeq:       r.lastSeq,
			Unsent:        true,
			TransferID:    "drain-" + r.genID,
			SupersedesGen: r.genID,
			Batches:       drainSubs,
		}
		if err := writeSpoolFileAtomic(handoffPath, drainSF); err != nil {
			return "", err
		}
	} else {
		handoffPath = prePath
	}

	if handoffPath != "" {
		if err := r.maybeCrash("after_drain_handoff_write_before_active_remove"); err != nil {
			return handoffPath, err
		}
	}
	r.batches = nil
	r.spillFiles = nil
	r.tailBatches = nil
	r.headSent = false
	r.headNackCount = 0
	_ = os.Remove(r.ActiveFilePath())
	_ = os.Remove(r.ActiveWALPath())
	releaseSpoolLock(r.lockFile, r.ActiveLockPath())
	r.lockFile = nil
	if err := syncDir(r.spoolDir); err != nil {
		return handoffPath, err
	}
	return handoffPath, nil
}

// spillOverflowLocked 强制执行 maxQueued 内存硬上限（N23）：
// 当常驻内存批次数超过 maxQueued 时，将溢出段原子落盘为不可变 spill-<gen>-<n>.json，保证常驻内存 O(maxQueued) 有界。
func (r *Reporter) spillOverflowLocked() (bool, error) {
	if r.spoolDir == "" || r.maxQueued < 2 {
		return false, nil
	}
	half := r.maxQueued / 2
	if half < 1 {
		half = 1
	}
	if len(r.spillFiles) == 0 && len(r.batches) > r.maxQueued {
		r.spillCounter++
		name := fmt.Sprintf("spill-%s-%06d.json", r.genID, r.spillCounter)
		full := filepath.Join(r.spoolDir, name)
		overflow := append([]trafficBatch(nil), r.batches[half:]...)
		sf := spoolFile{
			Version: spoolSchemaVersion,
			GenID:   r.genID,
			PID:     r.pid,
			LastSeq: r.lastSeq,
			Batches: overflow,
		}
		if err := writeSpoolFileAtomic(full, sf); err != nil {
			return false, err
		}
		r.spillFiles = append(r.spillFiles, name)
		r.batches = append([]trafficBatch(nil), r.batches[:half]...)
		return true, nil
	}
	if len(r.spillFiles) > 0 && len(r.tailBatches) >= half {
		r.spillCounter++
		name := fmt.Sprintf("spill-%s-%06d.json", r.genID, r.spillCounter)
		full := filepath.Join(r.spoolDir, name)
		sf := spoolFile{
			Version: spoolSchemaVersion,
			GenID:   r.genID,
			PID:     r.pid,
			LastSeq: r.lastSeq,
			Batches: append([]trafficBatch(nil), r.tailBatches...),
		}
		if err := writeSpoolFileAtomic(full, sf); err != nil {
			return false, err
		}
		r.spillFiles = append(r.spillFiles, name)
		r.tailBatches = nil
		return true, nil
	}
	return false, nil
}

// refillFromSpillLocked 当队头内存窗口排空时，按 FIFO 顺序懒加载最老的磁盘溢出分段或尾部缓冲窗口（N23）。
func (r *Reporter) refillFromSpillLocked() error {
	if len(r.batches) > 0 {
		return nil
	}
	if len(r.spillFiles) > 0 {
		consumed := r.spillFiles[0]
		full := filepath.Join(r.spoolDir, consumed)
		sf, err := readSpoolFile(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				r.spillFiles = r.spillFiles[1:]
				return r.refillFromSpillLocked()
			}
			return err
		}
		r.batches = sf.Batches
		r.spillFiles = r.spillFiles[1:]
		if err := r.persistCheckpointLocked(); err != nil {
			r.batches = nil
			r.spillFiles = append([]string{consumed}, r.spillFiles...)
			return err
		}
		_ = os.Remove(full)
		return syncDir(r.spoolDir)
	}
	if len(r.tailBatches) > 0 {
		r.batches = r.tailBatches
		r.tailBatches = nil
		return r.persistCheckpointLocked()
	}
	return nil
}

func (r *Reporter) enqueueAndSaveLocked(
	now time.Time,
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnaps []wire.NetCounterSnapshot,
) error {
	in := buildInputBatch(now, snap, forwards, connEvents, dropped, outbounds, ruleHits, netSnaps, r.limits)
	if !in.hasData() {
		if r.degraded && (len(r.batches) > 0 || len(r.spillFiles) > 0 || len(r.tailBatches) > 0) {
			return r.persistCheckpointLocked()
		}
		return nil
	}
	subs := splitBatch(in, r.limits)
	for i := range subs {
		seq := r.nextSeqLocked(now)
		subs[i].Seq = seq
		r.lastSeq = seq
		if len(r.spillFiles) > 0 {
			r.tailBatches = append(r.tailBatches, subs[i])
		} else {
			r.batches = append(r.batches, subs[i])
		}
	}
	pruned, _ := r.pruneExpiredLocked(now)
	coalesced := false
	if len(r.spillFiles) == 0 {
		var coalescedBatches []trafficBatch
		coalescedBatches, coalesced = coalesceTailBatches(r.batches, r.maxQueued, r.limits)
		if coalesced {
			r.batches = coalescedBatches
			r.ensureSeqMonotonicLocked(1, now)
		}
	}
	spilled, spillErr := r.spillOverflowLocked()
	if spillErr != nil {
		r.degraded = true
		r.lastPersistErr = spillErr
		return spillErr
	}
	// R-09/N23：若未发生结构重写或分段溢出且已有 checkpoint，仅向 active-*.wal 追加本次新增子批，避免全量重写队列。
	if pruned || coalesced || spilled || !r.hasCheckpoint || r.degraded {
		return r.persistCheckpointLocked()
	}
	return r.persistWALAppendLocked(walEntry{
		Op:      "add",
		LastSeq: r.lastSeq,
		Batches: subs,
	})
}

// Ack 收到对应 seq 的确认后弹出队头批次，并将新水位与变更提交到磁盘（R-09 增量 WAL / M30 / R2-22 绝不吞掉持久化或接管错误）。
// 注意：主控已确认该 seq 入账，磁盘临时满时内存仍推进队列避免已入账队头永久堵死后续积压，同时标记 degraded 并返回错误；
// 若进程在落盘前重启，重发该 seq 也会被主控按 seq<=last_traffic_seq 幂等去重。
func (r *Reporter) Ack(seq uint64) error {
	if seq == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.batches) == 0 || r.batches[0].Seq != seq {
		return nil
	}
	if seq > r.lastSeq {
		r.lastSeq = seq
	}
	// N23：立即清空队头引用并按需收缩底层数组，防止排空长队列时底层数组长期滞留内存。
	r.batches[0] = trafficBatch{}
	r.batches = r.batches[1:]
	if len(r.batches) == 0 {
		r.batches = nil
	} else if cap(r.batches) > 64 && len(r.batches) <= cap(r.batches)/4 {
		compacted := make([]trafficBatch, len(r.batches))
		copy(compacted, r.batches)
		r.batches = compacted
	}
	r.headSent = false
	r.headNackCount = 0

	var persistErr error
	if !r.hasCheckpoint || r.degraded {
		persistErr = r.persistCheckpointLocked()
	} else {
		persistErr = r.persistWALAppendLocked(walEntry{
			Op:      "ack",
			Seq:     seq,
			LastSeq: r.lastSeq,
		})
	}
	if persistErr != nil {
		return persistErr
	}
	if len(r.batches) == 0 && (len(r.spillFiles) > 0 || len(r.tailBatches) > 0) {
		if err := r.refillFromSpillLocked(); err != nil {
			return err
		}
	}
	// ACK 落盘成功后顺带扫描接管 handoff/遗留文件；adoptHandoffsLocked 内部自带快路径与事务回滚，错误直接向上返回不吞掉（R2-22 / N23）。
	_, adoptErr := r.adoptHandoffsLocked()
	return adoptErr
}

// NackResplit 兼容旧签名，返回队头是否已拆分为更小子批。
func (r *Reporter) NackResplit(nack wire.TrafficNack) (bool, error) {
	res, err := r.NackResplitEx(nack)
	return res.Split, err
}

// NackResplitEx 处理主控返回的 traffic.nack（R-01 / R-07）：
// - 可拆分时：拆分队头并重排整个队列 Seq 严格递增（防止 R-01 后续批次被主控当旧 Seq 丢弃）；
// - 不可再拆分时：有界重试退避，达到上限后将队头隔离至 rejected-*.json 并解除队列阻塞（R-07）。
func (r *Reporter) NackResplitEx(nack wire.TrafficNack) (NackResult, error) {
	if nack.Seq == 0 {
		return NackResult{}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.batches) == 0 || r.batches[0].Seq != nack.Seq {
		return NackResult{}, nil
	}
	head := r.batches[0]
	lim := r.limits
	if nack.MaxItems > 0 && nack.MaxItems < lim.MaxItems {
		lim.MaxItems = nack.MaxItems
	}
	if nack.MaxForwards > 0 && nack.MaxForwards < lim.MaxForwards {
		lim.MaxForwards = nack.MaxForwards
	}
	if nack.MaxOutbounds > 0 && nack.MaxOutbounds < lim.MaxOutbounds {
		lim.MaxOutbounds = nack.MaxOutbounds
	}
	if nack.MaxRuleHits > 0 && nack.MaxRuleHits < lim.MaxRuleHits {
		lim.MaxRuleHits = nack.MaxRuleHits
	}
	if nack.MaxBytes > 0 && nack.MaxBytes < lim.MaxBytes {
		lim.MaxBytes = nack.MaxBytes
	}

	subs := splitBatch(head, lim)
	if len(subs) <= 1 && batchEntryCount(&head) > 1 {
		if left, right, ok := halveBatch(head); ok {
			subs = []trafficBatch{left, right}
		}
	}
	now := r.now()
	if len(subs) <= 1 {
		// R-07/R2-22：不可再拆分批次——有界退避重试，超限后必须先成功落盘 rejected 文件再持久化弹出队头；
		// 任一持久化失败均不得弹出队头，返回退避待重试。
		r.headNackCount++
		if r.headNackCount >= r.maxNackRetries {
			rejPath, qErr := r.quarantineRejectedHeadLocked(head, nack, now)
			if qErr != nil {
				return NackResult{
					Split:   false,
					Retries: r.headNackCount,
					Backoff: 64 * time.Second,
				}, qErr
			}
			memSnap := r.snapshotMemoryLocked()
			r.batches = r.batches[1:]
			r.headSent = false
			r.headNackCount = 0
			if err := r.persistCheckpointLocked(); err != nil {
				r.restoreMemoryLocked(memSnap)
				return NackResult{
					Split:   false,
					Retries: r.headNackCount,
					Backoff: 64 * time.Second,
				}, err
			}
			return NackResult{
				Quarantined:  true,
				RejectedPath: rejPath,
				Retries:      r.maxNackRetries,
			}, nil
		}
		shift := r.headNackCount
		if shift > 6 {
			shift = 6
		}
		return NackResult{
			Split:   false,
			Retries: r.headNackCount,
			Backoff: time.Duration(1<<shift) * time.Second,
		}, nil
	}

	// R-01/R2-22：为拆分出的 subs 以及后续从未发送过的 rest 统一分配严格递增的新 Seq，持久化成功后才生效。
	memSnap := r.snapshotMemoryLocked()
	rest := r.batches[1:]
	next := make([]trafficBatch, 0, len(subs)+len(rest))
	for i := range subs {
		seq := r.nextSeqLocked(now)
		subs[i].Seq = seq
		r.lastSeq = seq
		next = append(next, subs[i])
	}
	for i := range rest {
		seq := r.nextSeqLocked(now)
		rest[i].Seq = seq
		r.lastSeq = seq
		next = append(next, rest[i])
	}
	r.batches = next
	r.headSent = false
	r.headNackCount = 0
	if err := r.persistCheckpointLocked(); err != nil {
		r.restoreMemoryLocked(memSnap)
		return NackResult{Split: false, Backoff: 2 * time.Second}, err
	}
	return NackResult{Split: true}, nil
}

func (r *Reporter) quarantineRejectedHeadLocked(head trafficBatch, nack wire.TrafficNack, now time.Time) (string, error) {
	if r.spoolDir == "" {
		return "", nil
	}
	if err := os.MkdirAll(r.spoolDir, 0o700); err != nil {
		return "", fmt.Errorf("traffic: mkdir rejected dir: %w", err)
	}
	rejPath := filepath.Join(r.spoolDir, fmt.Sprintf("rejected-%d-%d.json", head.Seq, now.UnixNano()))
	payload := struct {
		RejectedAt int64            `json:"rejected_at"`
		Nack       wire.TrafficNack `json:"nack"`
		Batch      trafficBatch     `json:"batch"`
	}{
		RejectedAt: now.Unix(),
		Nack:       nack,
		Batch:      head,
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("traffic: marshal rejected batch: %w", err)
	}
	if err := safego.WriteFileAtomicSync(rejPath, b, 0o600); err != nil {
		return "", fmt.Errorf("traffic: write rejected batch %s: %w", filepath.Base(rejPath), err)
	}
	if err := syncDir(r.spoolDir); err != nil {
		return "", err
	}
	return rejPath, nil
}

func (r *Reporter) persistWALAppendLocked(entry walEntry) error {
	if r.spoolDir == "" {
		return nil
	}
	if err := r.ensureOwnLockLocked(); err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	// R2-01：携带当前 checkpoint 的 walEpoch 与单调递增 LSN，确保崩溃恢复仅重放更晚记录。
	nextLSN := r.walLSN + 1
	entry.Epoch = r.walEpoch
	entry.LSN = nextLSN
	n, err := appendWALEntry(r.ActiveWALPath(), entry)
	if err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	r.walLSN = nextLSN
	if err := r.maybeCrash("after_wal_append"); err != nil {
		return err
	}
	r.walOps++
	r.walBytes += n
	r.degraded = false
	r.lastPersistErr = nil
	if r.walOps >= r.walCompactOps || r.walBytes >= r.walCompactBytes {
		return r.persistCheckpointLocked()
	}
	return nil
}

func (r *Reporter) persistCheckpointLocked() error {
	if r.spoolDir == "" {
		return nil
	}
	if err := r.ensureOwnLockLocked(); err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	nextEpoch := r.walEpoch + 1
	sf := spoolFile{
		Version:            spoolSchemaVersion,
		GenID:              r.genID,
		PID:                r.pid,
		Epoch:              nextEpoch,
		LastLSN:            r.walLSN,
		LastSeq:            r.lastSeq,
		AdoptedTransferIDs: append([]string(nil), r.adoptedTransferIDs...),
		AdoptedHashes:      append([]string(nil), r.adoptedHashes...),
		Batches:            r.batches,
		SpillFiles:         append([]string(nil), r.spillFiles...),
		TailBatches:        r.tailBatches,
	}
	if err := writeSpoolFileAtomic(r.ActiveFilePath(), sf); err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	r.walEpoch = nextEpoch
	if err := r.maybeCrash("after_checkpoint_write_before_wal_remove"); err != nil {
		return err
	}
	_ = os.Remove(r.ActiveWALPath())
	if err := syncDir(r.spoolDir); err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	r.hasCheckpoint = true
	r.walOps = 0
	r.walBytes = 0
	r.walCompactions++
	// R-06：压缩时同步更新旧版 traffic-last-seq，保证降级回旧版后 seq 水位不回退。
	if r.lastSeq > 0 && r.legacyLastSeqPath() != "" {
		_ = writeLegacyLastSeq(r.legacyLastSeqPath(), r.lastSeq)
	}
	r.degraded = false
	r.lastPersistErr = nil
	return nil
}

func (r *Reporter) nextSeqLocked(now time.Time) uint64 {
	ms := uint64(now.UnixMilli())
	if ms > r.lastSeq {
		return ms
	}
	return r.lastSeq + 1
}
