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

	mu             sync.Mutex
	lockFile       *os.File       // 当前世代独占 flock(LOCK_EX|LOCK_NB) 句柄，持有至 Close/退出
	batches        []trafficBatch // FIFO 队列：严格按 Seq 递增；batches[0] 在途期间（headSent=true）不可变且不被前置插入
	headSent       bool
	headNackCount  int
	lastSeq        uint64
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

// HasPending 返回当前是否存在尚未被主控 ACK 的在途或排队流量批次。
func (r *Reporter) HasPending() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	has := len(r.batches) > 0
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

// QueueLen 返回当前未确认批次数。
func (r *Reporter) QueueLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.batches)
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

	// 先读取 pre-handoff（保留原在途 Seq 排在队首）
	for _, p := range preHandoffs {
		sf, err := readSpoolFile(p)
		if err != nil {
			return err
		}
		r.adoptSpoolFileLocked(sf, true)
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
		sf, err := readSpoolWithWAL(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		r.adoptSpoolFileLocked(sf, false)
		toRemove = append(toRemove, p, walFilePathForActive(p))
		adopted = true
	}

	// 再读取 drain-handoff（排空尾批，分配新 Seq）
	for _, p := range drainHandoffs {
		sf, err := readSpoolFile(p)
		if err != nil {
			return err
		}
		r.adoptSpoolFileLocked(sf, false)
		toRemove = append(toRemove, p)
		adopted = true
	}

	// 3. 兼容旧版 traffic-pending.json（若存在）
	if r.legacyPath != "" {
		if st, err := readLegacyPendingFile(r.legacyPath); err == nil {
			r.adoptLegacyPendingLocked(st)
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
		releaseUncommitted = false
		for _, p := range toRemove {
			_ = os.Remove(p)
		}
		for _, lk := range acquiredLocks {
			releaseSpoolLock(lk.f, lk.path)
		}
	}
	return nil
}

func (r *Reporter) adoptSpoolFileLocked(sf spoolFile, prependPre bool) {
	now := r.now()
	if sf.LastSeq > r.lastSeq {
		r.lastSeq = sf.LastSeq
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
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		full := filepath.Join(r.spoolDir, name)
		if strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".json") {
			activeSet[name] = true
			if name != myActiveName {
				otherActiveSet[full] = struct{}{}
			}
		} else if strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".wal") {
			jsonName := strings.TrimSuffix(name, ".wal") + ".json"
			activeSet[jsonName] = true
			if name != myWALName {
				otherActiveSet[filepath.Join(r.spoolDir, jsonName)] = struct{}{}
			}
		}
	}

	var toRemove []string
	var adoptedFiles int
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		full := filepath.Join(r.spoolDir, name)
		switch {
		case strings.HasPrefix(name, "handoff-") && strings.HasSuffix(name, ".json"):
			if strings.HasPrefix(name, myHandoffPrefix) {
				continue
			}
			sf, err := readSpoolFile(full)
			if err != nil {
				if errors.Is(err, ErrCorruptSpool) {
					if q := quarantineCorruptFile(full, r.now()); q != "" {
						r.corruptQuarant = append(r.corruptQuarant, q)
					}
					continue
				}
				return adoptedFiles, err
			}
			r.adoptSpoolFileLocked(sf, strings.HasSuffix(name, "-pre.json"))
			toRemove = append(toRemove, full)
			adoptedFiles++

		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".lock") && name != myLockName:
			jsonName := strings.TrimSuffix(name, ".lock") + ".json"
			if !activeSet[jsonName] {
				if lk, acquired, err := acquireSpoolLock(full); err == nil && acquired {
					releaseSpoolLock(lk, full)
				}
			}
		}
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
		sf, err := readSpoolWithWAL(full)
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
			return adoptedFiles, err
		}
		acquiredLocks = append(acquiredLocks, heldLock{f: lk, path: lockPath})
		r.adoptSpoolFileLocked(sf, false)
		toRemove = append(toRemove, full, walFilePathForActive(full))
		adoptedFiles++
	}

	// R-04：兼容旧版 0.0.15/0.0.16 父进程排空后写入的 traffic-pending.json，复用 adoptLegacyPendingLocked 保留原 st.Seq。
	if r.legacyPath != "" {
		if st, err := readLegacyPendingFile(r.legacyPath); err == nil {
			r.adoptLegacyPendingLocked(st)
			toRemove = append(toRemove, r.legacyPath)
			adoptedFiles++
		}
	}

	if adoptedFiles > 0 {
		if err := r.persistCheckpointLocked(); err != nil {
			return adoptedFiles, err
		}
		releaseUncommitted = false
		for _, p := range toRemove {
			_ = os.Remove(p)
		}
		for _, lk := range acquiredLocks {
			releaseSpoolLock(lk.f, lk.path)
		}
	}
	return adoptedFiles, nil
}

// Pending 返回队头尚未收到 ack 的持久化上报（自动接管升级交接与孤儿文件、淘汰超 7 天过期批次，并标记队头在途）。
func (r *Reporter) Pending(online []wire.OnlineUser) (wire.TrafficReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.adoptHandoffsLocked()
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

// ExportLegacyForDowngrade 在降级回旧版 Agent（0.0.15/0.0.16/0.0.18）前尽力将未确认流量与水位写回旧版格式（R-06）：
// - 写入 traffic-last-seq 保证降级后 seq 严格单调不回退；
// - 若队列非空，将 batches[0] 写为旧版顶层 pending，batches[1:] 聚合写入 Buffered，保存至 traffic-pending.json。
func (r *Reporter) ExportLegacyForDowngrade() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.legacyLastSeqPath() != "" && r.lastSeq > 0 {
		if err := writeLegacyLastSeq(r.legacyLastSeqPath(), r.lastSeq); err != nil {
			return err
		}
	}
	if r.legacyPath == "" || len(r.batches) == 0 {
		return nil
	}
	head := r.batches[0]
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
	if len(r.batches) > 1 {
		var (
			bufTime    int64
			bufItems   []wire.TrafficItem
			bufFwds    []wire.ForwardTraffic
			bufEvs     []wire.ConnEvent
			bufDropped uint64
			bufOuts    []wire.OutboundTraffic
			bufHits    []wire.RuleHit
		)
		for _, b := range r.batches[1:] {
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

// SealPreSwitchover 在平滑升级启动子进程前封账当前未确认队列为 handoff-<gen>-pre.json（H07）。
// 保留队头在途批次的原始 Seq，保证子进程先发旧在途批次且不重复计费。
func (r *Reporter) SealPreSwitchover() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.spoolDir == "" {
		return "", nil
	}
	if len(r.batches) == 0 && r.lastSeq == 0 {
		return "", nil
	}
	handoffPath := filepath.Join(r.spoolDir, "handoff-"+r.genID+"-pre.json")
	sf := spoolFile{
		Version: spoolSchemaVersion,
		GenID:   r.genID,
		PID:     r.pid,
		LastSeq: r.lastSeq,
		Unsent:  false,
		Batches: append([]trafficBatch(nil), r.batches...),
	}
	if err := writeSpoolFileAtomic(handoffPath, sf); err != nil {
		return "", err
	}
	r.batches = nil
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
	return nil
}

// SealDrainHandoff 在平滑升级父进程排空旧连接后，将排空期间产生的未发送尾批封账交给子进程（H07）。
// 所有尾批标记 Unsent=true，子进程接管后会分配严格大于当前水位的新 Seq，彻底避免被主控去重丢弃。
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
	if in.hasData() {
		for _, sub := range splitBatch(in, r.limits) {
			r.batches = append(r.batches, sub)
		}
	}
	if r.lastSeq > 0 && r.legacyLastSeqPath() != "" {
		_ = writeLegacyLastSeq(r.legacyLastSeqPath(), r.lastSeq)
	}
	if r.spoolDir == "" {
		return "", nil
	}
	if len(r.batches) == 0 {
		_ = os.Remove(r.ActiveFilePath())
		_ = os.Remove(r.ActiveWALPath())
		releaseSpoolLock(r.lockFile, r.ActiveLockPath())
		r.lockFile = nil
		return "", nil
	}
	handoffPath := filepath.Join(r.spoolDir, "handoff-"+r.genID+"-drain.json")
	sf := spoolFile{
		Version: spoolSchemaVersion,
		GenID:   r.genID,
		PID:     r.pid,
		LastSeq: r.lastSeq,
		Unsent:  true,
		Batches: append([]trafficBatch(nil), r.batches...),
	}
	if err := writeSpoolFileAtomic(handoffPath, sf); err != nil {
		return "", err
	}
	r.batches = nil
	r.headSent = false
	r.headNackCount = 0
	_ = os.Remove(r.ActiveFilePath())
	_ = os.Remove(r.ActiveWALPath())
	releaseSpoolLock(r.lockFile, r.ActiveLockPath())
	r.lockFile = nil
	return handoffPath, nil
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
		if r.degraded && len(r.batches) > 0 {
			return r.persistCheckpointLocked()
		}
		return nil
	}
	subs := splitBatch(in, r.limits)
	for i := range subs {
		seq := r.nextSeqLocked(now)
		subs[i].Seq = seq
		r.lastSeq = seq
		r.batches = append(r.batches, subs[i])
	}
	pruned, _ := r.pruneExpiredLocked(now)
	coalescedBatches, coalesced := coalesceTailBatches(r.batches, r.maxQueued, r.limits)
	if coalesced {
		r.batches = coalescedBatches
		r.ensureSeqMonotonicLocked(1, now)
	}
	// R-09：若未发生结构重写且已有 checkpoint，仅向 active-*.wal 追加本次新增子批，避免全量重写队列。
	if pruned || coalesced || !r.hasCheckpoint || r.degraded {
		return r.persistCheckpointLocked()
	}
	return r.persistWALAppendLocked(walEntry{
		Op:      "add",
		LastSeq: r.lastSeq,
		Batches: subs,
	})
}

// Ack 收到对应 seq 的确认后弹出队头批次，并将新水位与变更提交到磁盘（R-09 增量 WAL / M30 返回错误不静默吞掉）。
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
	r.batches = r.batches[1:]
	r.headSent = false
	r.headNackCount = 0
	adopted, _ := r.adoptHandoffsLocked()
	if adopted > 0 {
		// adoptHandoffsLocked 已执行 persistCheckpointLocked
		return nil
	}
	if !r.hasCheckpoint || r.degraded {
		return r.persistCheckpointLocked()
	}
	return r.persistWALAppendLocked(walEntry{
		Op:      "ack",
		Seq:     seq,
		LastSeq: r.lastSeq,
	})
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
		// R-07：不可再拆分批次——有界退避重试，超限后隔离到 rejected 文件，绝不堵死队列
		r.headNackCount++
		if r.headNackCount >= r.maxNackRetries {
			rejPath := r.quarantineRejectedHeadLocked(head, nack, now)
			r.batches = r.batches[1:]
			r.headSent = false
			r.headNackCount = 0
			err := r.persistCheckpointLocked()
			return NackResult{
				Quarantined:  true,
				RejectedPath: rejPath,
				Retries:      r.maxNackRetries,
			}, err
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

	// R-01：为拆分出的 subs 以及后续从未发送过的 rest 统一分配严格递增的新 Seq，杜绝 Seq 倒挂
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
		return NackResult{Split: true}, err
	}
	return NackResult{Split: true}, nil
}

func (r *Reporter) quarantineRejectedHeadLocked(head trafficBatch, nack wire.TrafficNack, now time.Time) string {
	if r.spoolDir == "" {
		return ""
	}
	if err := os.MkdirAll(r.spoolDir, 0o700); err != nil {
		return ""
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
	if b, err := json.MarshalIndent(payload, "", "  "); err == nil {
		_ = safego.WriteFileAtomicSync(rejPath, b, 0o600)
	}
	return rejPath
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
	n, err := appendWALEntry(r.ActiveWALPath(), entry)
	if err != nil {
		r.degraded = true
		r.lastPersistErr = err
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
	sf := spoolFile{
		Version: spoolSchemaVersion,
		GenID:   r.genID,
		PID:     r.pid,
		LastSeq: r.lastSeq,
		Batches: r.batches,
	}
	if err := writeSpoolFileAtomic(r.ActiveFilePath(), sf); err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	_ = os.Remove(r.ActiveWALPath())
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
