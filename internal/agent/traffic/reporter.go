// Package traffic 管理 Agent 流量增量的磁盘持久化、分批、时间桶队列、平滑升级交接、重发与确认清理。
package traffic

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

// DefaultMaxBackfillAge 是 Agent 本地离线补报的最长保留窗口（7 天），
// 严格不超过主控 H13 持久化历史授权窗口（8 天），避免超期离线队列被主控拒绝或污染当前账期（M15）。
const DefaultMaxBackfillAge = 7 * 24 * time.Hour

// Option 配置 Reporter 行为（用于测试与升级世代隔离）。
type Option func(*Reporter)

func WithMaxBackfillAge(d time.Duration) Option {
	return func(r *Reporter) {
		if d > 0 {
			r.maxBackfillAge = d
		}
	}
}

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
	legacyPath     string // 兼容旧版 traffic-pending.json 路径（空表示纯内存模式）
	spoolDir       string // 每代独立 spool 目录：<dataDir>/traffic-spool
	genID          string
	pid            int // 仅用于日志与诊断，不用于进程存活判定
	now            func() time.Time
	limits         BatchLimits
	maxQueued      int
	maxBackfillAge time.Duration

	mu             sync.Mutex
	lockFile       *os.File       // 当前世代独占 flock(LOCK_EX|LOCK_NB) 句柄，持有至 Close/退出
	batches        []trafficBatch // FIFO 队列：batches[0] 为在途批次（Seq 与载荷严格不可变直至 Ack/Nack）
	lastSeq        uint64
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
		legacyPath:     pendingPath,
		now:            time.Now,
		pid:            os.Getpid(),
		limits:         DefaultBatchLimits(),
		maxQueued:      DefaultMaxQueuedBatches,
		maxBackfillAge: DefaultMaxBackfillAge,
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

func (r *Reporter) ActiveLockPath() string {
	return lockFilePathForActive(r.ActiveFilePath())
}

// Close 释放当前世代持有的 flock 锁句柄（不删除 active 文件，供后续重启进程接管水位与未确认批次）。
func (r *Reporter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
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

func (r *Reporter) legacyLastSeqPath() string {
	if r.legacyPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(r.legacyPath), "traffic-last-seq")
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

// ExpiredStats 返回因超过最长补报窗口（默认 7 天）被淘汰的批次数与总字节数。
func (r *Reporter) ExpiredStats() (batches uint64, bytes uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.expiredBatches, r.expiredBytes
}

func (r *Reporter) pruneExpiredLocked(now time.Time) bool {
	if r.maxBackfillAge <= 0 || len(r.batches) == 0 {
		return false
	}
	cutoff := now.Unix() - int64(r.maxBackfillAge.Seconds())
	kept := r.batches[:0]
	pruned := false
	for _, b := range r.batches {
		if b.Time > 0 && b.Time < cutoff {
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
	}
	return pruned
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

	// 1. 读取旧版 traffic-last-seq（若存在）
	if seq, err := readLegacyLastSeq(r.legacyLastSeqPath()); err != nil {
		if errors.Is(err, ErrCorruptSpool) {
			return err
		}
		return err
	} else if seq > r.lastSeq {
		r.lastSeq = seq
		adopted = true
	}

	// 2. 扫描 spoolDir 中已退出的旧世代 active-*.json 以及所有 handoff-*.json
	entries, err := os.ReadDir(r.spoolDir)
	if err != nil {
		return fmt.Errorf("traffic: read spool dir: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var preHandoffs []string
	var drainHandoffs []string
	var otherActives []string
	myActiveName := "active-" + r.genID + ".json"

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		full := filepath.Join(r.spoolDir, name)
		switch {
		case strings.HasPrefix(name, "handoff-") && strings.HasSuffix(name, "-pre.json"):
			preHandoffs = append(preHandoffs, full)
		case strings.HasPrefix(name, "handoff-"):
			drainHandoffs = append(drainHandoffs, full)
		case strings.HasPrefix(name, "active-") && name != myActiveName:
			otherActives = append(otherActives, full)
		}
	}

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

	// 再通过 flock(LOCK_EX|LOCK_NB) 判定其他 active-*.json 持有者是否已退出（不受 PID 复用影响）
	for _, p := range otherActives {
		lockPath := lockFilePathForActive(p)
		lk, acquired, err := acquireSpoolLock(lockPath)
		if err != nil {
			return err
		}
		if !acquired {
			// 锁正被存活持有者占用（如平滑升级期间仍在排空的父进程），绝不抢占其 active 文件
			continue
		}
		acquiredLocks = append(acquiredLocks, heldLock{f: lk, path: lockPath})
		sf, err := readSpoolFile(p)
		if err != nil {
			return err
		}
		r.adoptSpoolFileLocked(sf, false)
		toRemove = append(toRemove, p)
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
		if err := r.persistLocked(); err != nil {
			return err
		}
		releaseUncommitted = false
		for _, p := range toRemove {
			_ = os.Remove(p)
		}
		for _, lk := range acquiredLocks {
			releaseSpoolLock(lk.f, lk.path)
		}
		if r.legacyLastSeqPath() != "" {
			_ = os.Remove(r.legacyLastSeqPath())
		}
	}
	return nil
}

func (r *Reporter) adoptSpoolFileLocked(sf spoolFile, prependPre bool) {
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
				sub.Seq = r.nextSeqLocked(r.now())
				r.lastSeq = sub.Seq
				imported = append(imported, sub)
			}
			continue
		}
		if b.Seq == 0 {
			b.Seq = r.nextSeqLocked(r.now())
			r.lastSeq = b.Seq
		} else if b.Seq > r.lastSeq {
			r.lastSeq = b.Seq
		}
		imported = append(imported, b)
	}
	if len(imported) == 0 {
		return
	}
	if prependPre && len(r.batches) > 0 {
		r.batches = append(imported, r.batches...)
	} else {
		r.batches = append(r.batches, imported...)
	}
	r.batches = coalesceTailBatches(r.batches, r.maxQueued, r.limits)
}

func (r *Reporter) adoptLegacyPendingLocked(st *legacyPendingState) {
	if st == nil {
		return
	}
	if st.Seq > r.lastSeq {
		r.lastSeq = st.Seq
	}
	if st.hasData() {
		b := trafficBatch{
			Seq:               st.Seq,
			Time:              st.Time,
			Items:             st.Items,
			Forwards:          st.Forwards,
			ConnEvents:        st.ConnEvents,
			ConnEventsDropped: st.ConnEventsDropped,
			Outbounds:         st.Outbounds,
			RuleHits:          st.RuleHits,
		}
		if b.Seq == 0 {
			b.Seq = r.nextSeqLocked(r.now())
			r.lastSeq = b.Seq
		}
		r.batches = append(r.batches, b)
	}
	if st.Buffered != nil && st.Buffered.hasData() {
		buf := trafficBatch{
			Time:              st.Buffered.Time,
			Items:             st.Buffered.Items,
			Forwards:          st.Buffered.Forwards,
			ConnEvents:        st.Buffered.ConnEvents,
			ConnEventsDropped: st.Buffered.ConnEventsDropped,
			Outbounds:         st.Buffered.Outbounds,
			RuleHits:          st.Buffered.RuleHits,
		}
		for _, sub := range splitBatch(buf, r.limits) {
			sub.Seq = r.nextSeqLocked(r.now())
			r.lastSeq = sub.Seq
			r.batches = append(r.batches, sub)
		}
	}
}

// AdoptHandoffs 扫描并接管其他世代写入的 handoff-*.json 以及旧版 traffic-pending.json（H07）。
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
	myLockName := "active-" + r.genID + ".lock"
	activeSet := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "active-") && strings.HasSuffix(e.Name(), ".json") {
			activeSet[e.Name()] = true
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

		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".json") && name != myActiveName:
			// 运行期周期性扫描遗留 active-*.json：通过 flock(LOCK_EX|LOCK_NB) 判定原持有者已死则立即接管。
			lockPath := lockFilePathForActive(full)
			lk, acquired, err := acquireSpoolLock(lockPath)
			if err != nil || !acquired {
				continue
			}
			sf, err := readSpoolFile(full)
			if err != nil {
				if errors.Is(err, ErrCorruptSpool) {
					if q := quarantineCorruptFile(full, r.now()); q != "" {
						r.corruptQuarant = append(r.corruptQuarant, q)
					}
					releaseSpoolLock(lk, lockPath)
					continue
				}
				releaseSpoolLock(lk, "")
				return adoptedFiles, err
			}
			acquiredLocks = append(acquiredLocks, heldLock{f: lk, path: lockPath})
			r.adoptSpoolFileLocked(sf, false)
			toRemove = append(toRemove, full)
			adoptedFiles++

		case strings.HasPrefix(name, "active-") && strings.HasSuffix(name, ".lock") && name != myLockName:
			// 清理无对应 active-*.json 的孤立 .lock 文件
			jsonName := strings.TrimSuffix(name, ".lock") + ".json"
			if !activeSet[jsonName] {
				if lk, acquired, err := acquireSpoolLock(full); err == nil && acquired {
					releaseSpoolLock(lk, full)
				}
			}
		}
	}

	// 兼容旧版 0.0.16 父进程排空后写入的 traffic-pending.json
	if r.legacyPath != "" {
		if st, err := readLegacyPendingFile(r.legacyPath); err == nil {
			// 旧父进程排空尾批从未发送过当前新内容，强制作为新 Seq 接管避免被主控去重
			if st.hasData() {
				b := trafficBatch{
					Time:              st.Time,
					Items:             st.Items,
					Forwards:          st.Forwards,
					ConnEvents:        st.ConnEvents,
					ConnEventsDropped: st.ConnEventsDropped,
					Outbounds:         st.Outbounds,
					RuleHits:          st.RuleHits,
				}
				for _, sub := range splitBatch(b, r.limits) {
					sub.Seq = r.nextSeqLocked(r.now())
					r.lastSeq = sub.Seq
					r.batches = append(r.batches, sub)
				}
			}
			if st.Buffered != nil && st.Buffered.hasData() {
				buf := trafficBatch{
					Time:              st.Buffered.Time,
					Items:             st.Buffered.Items,
					Forwards:          st.Buffered.Forwards,
					ConnEvents:        st.Buffered.ConnEvents,
					ConnEventsDropped: st.Buffered.ConnEventsDropped,
					Outbounds:         st.Buffered.Outbounds,
					RuleHits:          st.Buffered.RuleHits,
				}
				for _, sub := range splitBatch(buf, r.limits) {
					sub.Seq = r.nextSeqLocked(r.now())
					r.lastSeq = sub.Seq
					r.batches = append(r.batches, sub)
				}
			}
			toRemove = append(toRemove, r.legacyPath)
			adoptedFiles++
		}
	}

	if adoptedFiles > 0 {
		if err := r.persistLocked(); err != nil {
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

// Pending 返回队头尚未收到 ack 的持久化上报（断线重连后立即重发，同时自动接管升级交接文件并淘汰超 7 天过期批次）。
func (r *Reporter) Pending(online []wire.OnlineUser) (wire.TrafficReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.adoptHandoffsLocked()
	if r.pruneExpiredLocked(r.now()) {
		_ = r.persistLocked()
	}
	if len(r.batches) == 0 {
		return wire.TrafficReport{}, false
	}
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
	if err := r.persistLocked(); err != nil {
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
	if err := r.persistLocked(); err != nil {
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
	if r.spoolDir == "" {
		return "", nil
	}
	if len(r.batches) == 0 {
		_ = os.Remove(r.ActiveFilePath())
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
	_ = os.Remove(r.ActiveFilePath())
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
		// 即使没有新数据，若之前处于降级态且队列有数据，尝试自愈落盘
		if r.degraded && len(r.batches) > 0 {
			return r.persistLocked()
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
	r.pruneExpiredLocked(now)
	r.batches = coalesceTailBatches(r.batches, r.maxQueued, r.limits)
	return r.persistLocked()
}

// Ack 收到对应 seq 的确认后弹出队头批次，并将新水位与剩余队列原子提交到磁盘（M30）。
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
	_, _ = r.adoptHandoffsLocked()
	return r.persistLocked()
}

// NackResplit 收到主控的 traffic.nack（batch_too_large）时，将队头批次按主控上限重新拆分为更小子批，
// 分配新 Seq 并原子持久化（H05）。返回是否执行了拆分。
func (r *Reporter) NackResplit(nack wire.TrafficNack) (bool, error) {
	if nack.Seq == 0 {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.batches) == 0 || r.batches[0].Seq != nack.Seq {
		return false, nil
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
		// 若主控未返回更小上限或字节估算边界导致未拆开，强制对半拆分以保证前进
		if left, right, ok := halveBatch(head); ok {
			subs = []trafficBatch{left, right}
		}
	}
	if len(subs) <= 1 {
		return false, nil
	}
	now := r.now()
	for i := range subs {
		seq := r.nextSeqLocked(now)
		subs[i].Seq = seq
		r.lastSeq = seq
	}
	rest := r.batches[1:]
	next := make([]trafficBatch, 0, len(subs)+len(rest))
	next = append(next, subs...)
	next = append(next, rest...)
	r.batches = next
	if err := r.persistLocked(); err != nil {
		return true, err
	}
	return true, nil
}

func (r *Reporter) persistLocked() error {
	if r.spoolDir == "" {
		return nil
	}
	if err := r.ensureOwnLockLocked(); err != nil {
		r.degraded = true
		r.lastPersistErr = err
		return err
	}
	// 始终将 last_seq 与 batches 原子写入同一个 active-<genID>.json，即使 batches 为空也不删除，
	// 彻底消除水位保存失败被吞或与队列不一致的风险（M30）。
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
