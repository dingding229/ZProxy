package probe

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"

	"zproxy/internal/wire"
)

const (
	defaultProbeInterval = 60 * time.Second
	defaultProbeCount    = 5
	defaultTCPTimeout    = 3 * time.Second
)

// Timer 抽象定时器，便于单元测试注入假时钟。
type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

// Clock 抽象时钟，便于单元测试验证样本分布与汇总。
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

type realTimer struct {
	t *time.Timer
}

func (r *realTimer) C() <-chan time.Time        { return r.t.C }
func (r *realTimer) Stop() bool                 { return r.t.Stop() }
func (r *realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }

type realClock struct{}

func (realClock) Now() time.Time              { return time.Now() }
func (realClock) NewTimer(d time.Duration) Timer { return &realTimer{t: time.NewTimer(d)} }

// DialFunc 执行单次 TCP 探测并返回连接耗时与错误。
type DialFunc func(ctx context.Context, addr string, outbound wire.OutboundSpec) (time.Duration, error)

type sample struct {
	ok        bool
	latencyMs float64
	errCode   string
}

type targetWorker struct {
	id   int64
	addr string

	cancel context.CancelFunc
	done   chan struct{}

	mu      sync.Mutex
	samples []sample
}

func (w *targetWorker) addSample(s sample) {
	w.mu.Lock()
	w.samples = append(w.samples, s)
	w.mu.Unlock()
}

func (w *targetWorker) drainSamples() []sample {
	w.mu.Lock()
	out := w.samples
	w.samples = nil
	w.mu.Unlock()
	return out
}

// Scheduler 管理周期性 TCP 延迟探测（E6）。
// 目标变化时增量调整，仅增删或重建变更目标的协程，不重启未变化目标。
type Scheduler struct {
	clock      Clock
	dialFn     DialFunc
	tcpTimeout time.Duration
	onReport   func(wire.ProbeReport)

	mu          sync.Mutex
	interval    time.Duration
	count       int
	outbound    wire.OutboundSpec
	workers     map[int64]*targetWorker
	flushCancel context.CancelFunc
	flushDone   chan struct{}
	nextSlot    int
}

type SchedulerOption func(*Scheduler)

func WithClock(c Clock) SchedulerOption {
	return func(s *Scheduler) {
		if c != nil {
			s.clock = c
		}
	}
}

func WithDialFunc(fn DialFunc) SchedulerOption {
	return func(s *Scheduler) {
		if fn != nil {
			s.dialFn = fn
		}
	}
}

func WithTCPTimeout(d time.Duration) SchedulerOption {
	return func(s *Scheduler) {
		if d > 0 {
			s.tcpTimeout = d
		}
	}
}

func NewScheduler(onReport func(wire.ProbeReport), opts ...SchedulerOption) *Scheduler {
	s := &Scheduler{
		clock:      realClock{},
		dialFn:     DialTCP,
		tcpTimeout: defaultTCPTimeout,
		onReport:   onReport,
		workers:    make(map[int64]*targetWorker),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Apply 根据最新 ProbeSpec 与 OutboundSpec 增量更新探测任务。
// 当 spec 为 nil 或 Targets 为空时停止所有探测。
func (s *Scheduler) Apply(ctx context.Context, spec *wire.ProbeSpec, outbound wire.OutboundSpec) {
	s.mu.Lock()
	s.outbound = outbound

	if spec == nil || len(spec.Targets) == 0 {
		toStop, flushDone := s.stopAllLocked()
		s.mu.Unlock()
		if flushDone != nil {
			<-flushDone
		}
		waitWorkers(toStop)
		return
	}

	interval := time.Duration(spec.IntervalSec) * time.Second
	if interval <= 0 {
		interval = defaultProbeInterval
	}
	count := spec.Count
	if count <= 0 {
		count = defaultProbeCount
	}

	cadenceChanged := s.interval != interval || s.count != count
	var toStop []*targetWorker
	var oldFlushCancel context.CancelFunc
	var oldFlushDone chan struct{}

	if cadenceChanged {
		for id, w := range s.workers {
			w.cancel()
			toStop = append(toStop, w)
			delete(s.workers, id)
		}
		if s.flushCancel != nil {
			oldFlushCancel = s.flushCancel
			oldFlushDone = s.flushDone
			s.flushCancel = nil
			s.flushDone = nil
		}
		s.interval = interval
		s.count = count
		s.nextSlot = 0
	}

	desired := make(map[int64]wire.ProbeTarget, len(spec.Targets))
	for _, t := range spec.Targets {
		desired[t.ID] = t
	}

	// 停止已删除或地址变化的目标
	for id, w := range s.workers {
		dt, ok := desired[id]
		if !ok || dt.Addr != w.addr {
			w.cancel()
			toStop = append(toStop, w)
			delete(s.workers, id)
		}
	}

	// 为新增目标启动 worker，错开初始偏移
	step := interval / time.Duration(count)
	if step <= 0 {
		step = time.Millisecond
	}
	totalTargets := len(spec.Targets)
	if totalTargets < 1 {
		totalTargets = 1
	}

	for idx, t := range spec.Targets {
		if _, exists := s.workers[t.ID]; exists {
			continue
		}
		slot := idx
		if !cadenceChanged {
			slot = s.nextSlot % totalTargets
			s.nextSlot++
		}
		initialDelay := (step * time.Duration(slot)) / time.Duration(totalTargets)
		wctx, wcancel := context.WithCancel(ctx)
		w := &targetWorker{
			id:     t.ID,
			addr:   t.Addr,
			cancel: wcancel,
			done:   make(chan struct{}),
		}
		s.workers[t.ID] = w
		go s.runWorker(wctx, w, initialDelay, step)
	}

	// 若尚未启动间隔上报协程，则启动之
	if s.flushCancel == nil {
		fctx, fcancel := context.WithCancel(ctx)
		fdone := make(chan struct{})
		s.flushCancel = fcancel
		s.flushDone = fdone
		go s.runFlushLoop(fctx, fdone, interval)
	}

	s.mu.Unlock()

	if oldFlushCancel != nil {
		oldFlushCancel()
		<-oldFlushDone
	}
	waitWorkers(toStop)
}

// Close 停止全部探测与上报协程。
func (s *Scheduler) Close() {
	s.mu.Lock()
	toStop, flushDone := s.stopAllLocked()
	s.mu.Unlock()
	if flushDone != nil {
		<-flushDone
	}
	waitWorkers(toStop)
}

func (s *Scheduler) stopAllLocked() ([]*targetWorker, chan struct{}) {
	toStop := make([]*targetWorker, 0, len(s.workers))
	for id, w := range s.workers {
		w.cancel()
		toStop = append(toStop, w)
		delete(s.workers, id)
	}
	var flushDone chan struct{}
	if s.flushCancel != nil {
		fc := s.flushCancel
		flushDone = s.flushDone
		s.flushCancel = nil
		s.flushDone = nil
		fc()
	}
	s.interval = 0
	s.count = 0
	return toStop, flushDone
}

func waitWorkers(workers []*targetWorker) {
	for _, w := range workers {
		<-w.done
	}
}

func (s *Scheduler) getOutbound() wire.OutboundSpec {
	s.mu.Lock()
	out := s.outbound
	s.mu.Unlock()
	return out
}

func (s *Scheduler) runWorker(ctx context.Context, w *targetWorker, initialDelay, step time.Duration) {
	defer close(w.done)

	if initialDelay > 0 {
		t := s.clock.NewTimer(initialDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}

	s.probeOnce(ctx, w)

	timer := s.clock.NewTimer(step)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C():
			s.probeOnce(ctx, w)
			timer.Reset(step)
		}
	}
}

func (s *Scheduler) probeOnce(ctx context.Context, w *targetWorker) {
	if ctx.Err() != nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, s.tcpTimeout)
	dur, err := s.dialFn(pctx, w.addr, s.getOutbound())
	cancel()

	if ctx.Err() != nil {
		return
	}
	if err != nil {
		w.addSample(sample{
			ok:      false,
			errCode: classifyError(err, false),
		})
		return
	}
	ms := float64(dur.Microseconds()) / 1000.0
	if ms < 0 {
		ms = 0
	}
	w.addSample(sample{
		ok:        true,
		latencyMs: ms,
	})
}

func (s *Scheduler) runFlushLoop(ctx context.Context, done chan struct{}, interval time.Duration) {
	defer close(done)
	timer := s.clock.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C():
			s.flushReport()
			timer.Reset(interval)
		}
	}
}

func (s *Scheduler) flushReport() {
	s.mu.Lock()
	workers := make([]*targetWorker, 0, len(s.workers))
	for _, w := range s.workers {
		workers = append(workers, w)
	}
	s.mu.Unlock()

	sort.Slice(workers, func(i, j int) bool { return workers[i].id < workers[j].id })

	results := make([]wire.ProbeResult, 0, len(workers))
	for _, w := range workers {
		samples := w.drainSamples()
		if len(samples) == 0 {
			continue
		}
		results = append(results, SummarizeSamples(w.id, samples))
	}
	if len(results) == 0 || s.onReport == nil {
		return
	}
	s.onReport(wire.ProbeReport{
		Time:    s.clock.Now().Unix(),
		Results: results,
	})
}

// SummarizeSamples 把一个间隔内的原始样本汇总为 wire.ProbeResult。
func SummarizeSamples(targetID int64, samples []sample) wire.ProbeResult {
	res := wire.ProbeResult{
		TargetID: targetID,
		Sent:     len(samples),
	}
	okLatencies := make([]float64, 0, len(samples))
	var lastErr string
	for _, s := range samples {
		if s.ok {
			okLatencies = append(okLatencies, s.latencyMs)
		} else {
			res.Lost++
			if s.errCode != "" {
				lastErr = s.errCode
			}
		}
	}
	if len(okLatencies) == 0 {
		res.Error = lastErr
		return res
	}
	minV := okLatencies[0]
	maxV := okLatencies[0]
	sum := 0.0
	for _, v := range okLatencies {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	avgV := sum / float64(len(okLatencies))

	var jitterV float64
	if len(okLatencies) >= 2 {
		jSum := 0.0
		for i := 1; i < len(okLatencies); i++ {
			jSum += math.Abs(okLatencies[i] - okLatencies[i-1])
		}
		jitterV = jSum / float64(len(okLatencies)-1)
	}

	res.MinMs = round2(minV)
	res.AvgMs = round2(avgV)
	res.MaxMs = round2(maxV)
	res.JitterMs = round2(jitterV)
	return res
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
