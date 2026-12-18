// Package errlog 实现问题库（error_logs）的内存聚合、批量异步入库、slog.Handler 接入与系统错误告警触发。
package errlog

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

const (
	DefaultFlushInterval   = 5 * time.Second
	DefaultMaxBuffer       = 1024
	DefaultMaxDetail       = store.ErrorLogMaxDetailSize
	burstWindowMin         = 10               // 10 分钟滑动计数环
	burstThreshold         = 20               // 10 分钟内超过 20 次触发告警
	alertMapPruneThreshold = 2048             // 超过该阈值后按时间清理过期项
	alertMapHardCap        = 4096             // 硬上限：清理后仍超出时截断，防内存无界增长
	alertPruneMinInterval  = 10 * time.Second // 阈值内节流清理频率，避免 O(N²) 遍历
)

type skipCollectorKey struct{}

// WithSkipCollector 标记该上下文中的日志不再触发问题库入库（防止递归或去重）。
func WithSkipCollector(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, skipCollectorKey{}, true)
}

// Entry 表示一条待聚合入库的问题记录。
type Entry struct {
	Source        string
	NodeID        int64
	NodeName      string
	AgentVersion  string
	Level         string // warn | error
	Component     string
	Message       string
	Fingerprint   string
	Count         int64
	FirstAt       int64
	LastAt        int64
	LastRequestID string
	Detail        string
}

// Stats 返回收集器的内部运行统计。
type Stats struct {
	Dropped     uint64 `json:"dropped"`
	WriteErrors uint64 `json:"write_errors"`
	Buffered    int    `json:"buffered"`
}

// burstRing 是固定 10 分钟粒度的计数环，避免切片分配与扩容。
type burstRing struct {
	lastMin int64
	buckets [burstWindowMin]int32
}

func (b *burstRing) add(nowMin int64, delta int32) int32 {
	if delta < 0 {
		delta = 0
	}
	if b.lastMin == 0 || nowMin-b.lastMin >= burstWindowMin {
		b.buckets = [burstWindowMin]int32{}
		b.lastMin = nowMin
	} else if nowMin > b.lastMin {
		for m := b.lastMin + 1; m <= nowMin; m++ {
			b.buckets[m%burstWindowMin] = 0
		}
		b.lastMin = nowMin
	}
	if nowMin >= b.lastMin {
		b.buckets[nowMin%burstWindowMin] += delta
	}
	var sum int32
	for _, v := range b.buckets {
		sum += v
	}
	return sum
}

// Option 配置 Collector。
type Option func(*Collector)

func WithMaxBuffer(n int) Option {
	return func(c *Collector) {
		if n > 0 {
			c.maxBuffer = n
		}
	}
}

func WithNow(fn func() time.Time) Option {
	return func(c *Collector) {
		if fn != nil {
			c.now = fn
		}
	}
}

func WithAlertEmitter(fn func(ctx context.Context, ev alerts.Event)) Option {
	return func(c *Collector) {
		c.emitAlert = fn
	}
}

// Collector 聚合来自主控 slog、Agent 上报与前端上报的 Warn/Error 并批量写入 error_logs。
type Collector struct {
	store         *store.Store
	flushInterval time.Duration
	maxBuffer     int
	now           func() time.Time
	emitAlert     func(ctx context.Context, ev alerts.Event)

	mu          sync.Mutex
	buf         map[string]*Entry
	flushMu     sync.Mutex // 串行化后台 flush / FlushNow / Close
	dropped     atomic.Uint64
	writeErrors atomic.Uint64
	lastErrAt   atomic.Int64
	paused      atomic.Bool
	closed      atomic.Bool

	alertMu         sync.Mutex
	recentHits      map[string]*burstRing
	lastAlertDay    map[string]int32 // YYYYMMDD 整数，避免字符串分配
	lastRecentPrune time.Time
	lastAlertPrune  time.Time

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
	notifyCh chan struct{}
	started  atomic.Bool
}

// New 创建一个问题库收集器。
func New(st *store.Store, opts ...Option) *Collector {
	c := &Collector{
		store:         st,
		flushInterval: DefaultFlushInterval,
		maxBuffer:     DefaultMaxBuffer,
		now:           time.Now,
		emitAlert:     alerts.Emit,
		buf:           make(map[string]*Entry),
		recentHits:    make(map[string]*burstRing),
		lastAlertDay:  make(map[string]int32),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
		notifyCh:      make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Start 启动后台按需批量落盘协程：缓冲为空时完全休眠（0 空载唤醒），收到首条错误后按 flushInterval 合并刷盘。
func (c *Collector) Start(ctx context.Context) {
	if !c.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer close(c.doneCh)
		var timer *time.Timer
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		for {
			c.mu.Lock()
			hasPending := len(c.buf) > 0
			c.mu.Unlock()

			if !hasPending {
				select {
				case <-ctx.Done():
					c.flushSafe(context.Background())
					return
				case <-c.stopCh:
					c.flushSafe(context.Background())
					return
				case <-c.notifyCh:
				}
			}

			if timer == nil {
				timer = time.NewTimer(c.flushInterval)
			} else {
				timer.Reset(c.flushInterval)
			}
			select {
			case <-ctx.Done():
				c.flushSafe(context.Background())
				return
			case <-c.stopCh:
				c.flushSafe(context.Background())
				return
			case <-timer.C:
				c.flushSafe(ctx)
			}
		}
	}()
}

// Close 停止收集器并串行地将剩余缓冲刷入数据库。
func (c *Collector) Close() {
	c.closed.Store(true)
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	if c.started.Load() {
		<-c.doneCh
	} else {
		c.flushSafe(context.Background())
	}
}

// Pause 在数据库恢复替换库期间暂停刷盘（等待正在进行的 flush 结束，避免与 ReplaceDB 冲突）。
func (c *Collector) Pause() {
	if c == nil {
		return
	}
	c.paused.Store(true)
	// 等待当前正在执行的 flush 完成
	c.flushMu.Lock()
	c.flushMu.Unlock()
}

// Resume 恢复刷盘。
func (c *Collector) Resume() {
	if c == nil {
		return
	}
	c.paused.Store(false)
}

// Stats 返回内部计数快照。
func (c *Collector) Stats() Stats {
	c.mu.Lock()
	n := len(c.buf)
	c.mu.Unlock()
	return Stats{
		Dropped:     c.dropped.Load(),
		WriteErrors: c.writeErrors.Load(),
		Buffered:    n,
	}
}

// Record 将一条问题记录写入内存聚合缓冲。
func (c *Collector) Record(e Entry) {
	if c == nil || c.closed.Load() {
		return
	}
	nowUnix := c.now().Unix()
	src := strings.ToLower(strings.TrimSpace(e.Source))
	if src != store.ErrorSourceAgent && src != store.ErrorSourceWeb {
		src = store.ErrorSourceMaster
	}
	lvl := strings.ToLower(strings.TrimSpace(e.Level))
	if lvl != "error" {
		lvl = "warn"
	}
	msg := logx.RedactString(strings.TrimSpace(e.Message))
	if msg == "" {
		msg = "(empty)"
	}
	msg = logx.TruncateUTF8(msg, 512)
	comp := logx.TruncateUTF8(strings.TrimSpace(e.Component), 128)
	detail := logx.TruncateUTF8(logx.RedactString(e.Detail), DefaultMaxDetail)
	reqID := logx.TruncateUTF8(strings.TrimSpace(e.LastRequestID), 64)

	fp := strings.TrimSpace(e.Fingerprint)
	if fp == "" {
		// Master node issues are keyed by normalized message and server, not
		// the logging caller, request, user or the server's mutable display name.
		component := comp
		if src == store.ErrorSourceMaster && e.NodeID > 0 {
			component = ""
		}
		fp = logx.Fingerprint(src, e.NodeID, component, msg)
	}
	cnt := e.Count
	if cnt <= 0 {
		cnt = 1
	}
	firstAt := e.FirstAt
	if firstAt <= 0 {
		firstAt = nowUnix
	}
	lastAt := e.LastAt
	if lastAt <= 0 {
		lastAt = firstAt
	}

	c.mu.Lock()
	c.mergeLocked(&Entry{
		Source:        src,
		NodeID:        e.NodeID,
		NodeName:      e.NodeName,
		AgentVersion:  e.AgentVersion,
		Level:         lvl,
		Component:     comp,
		Message:       msg,
		Fingerprint:   fp,
		Count:         cnt,
		FirstAt:       firstAt,
		LastAt:        lastAt,
		LastRequestID: reqID,
		Detail:        detail,
	})
	c.mu.Unlock()
	if c.notifyCh != nil {
		select {
		case c.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (c *Collector) mergeLocked(e *Entry) {
	if cur, ok := c.buf[e.Fingerprint]; ok {
		cur.Count += e.Count
		if e.FirstAt < cur.FirstAt {
			cur.FirstAt = e.FirstAt
		}
		if e.LastAt >= cur.LastAt {
			cur.LastAt = e.LastAt
			cur.AgentVersion = e.AgentVersion
			if e.Detail != "" {
				cur.Detail = e.Detail
			}
			if e.LastRequestID != "" {
				cur.LastRequestID = e.LastRequestID
			}
			cur.Message = e.Message
		}
		if e.Level == "error" {
			cur.Level = "error"
		}
		if e.NodeName != "" {
			cur.NodeName = e.NodeName
		}
		return
	}
	if len(c.buf) >= c.maxBuffer {
		c.dropped.Add(uint64(e.Count))
		return
	}
	c.buf[e.Fingerprint] = e
	if c.notifyCh != nil {
		select {
		case c.notifyCh <- struct{}{}:
		default:
		}
	}
}

// FlushNow 立即把内存缓冲批量写入数据库（串行，主要用于测试或列表查询前刷新）。
func (c *Collector) FlushNow(ctx context.Context) error {
	return c.flush(ctx)
}

func (c *Collector) flushSafe(ctx context.Context) {
	if err := c.flush(ctx); err != nil {
		c.writeErrors.Add(1)
		// 写库自身的错误绝不能再通过 slog 输出，只限流写 stderr 防刷屏与防递归。
		now := c.now().Unix()
		last := c.lastErrAt.Load()
		if now-last >= 30 && c.lastErrAt.CompareAndSwap(last, now) {
			fmt.Fprintf(os.Stderr, "errlog: flush to db failed: %v\n", err)
		}
	}
}

func (c *Collector) flush(ctx context.Context) error {
	if c == nil || c.store == nil || c.paused.Load() {
		return nil
	}
	// 快路径：先无锁/轻量检查是否为空，空闲时不做任何分配
	c.mu.Lock()
	if len(c.buf) == 0 {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	c.flushMu.Lock()
	defer c.flushMu.Unlock()

	if c.paused.Load() {
		return nil
	}
	c.mu.Lock()
	if len(c.buf) == 0 {
		c.mu.Unlock()
		return nil
	}
	drained := make([]*Entry, 0, len(c.buf))
	for _, e := range c.buf {
		drained = append(drained, e)
	}
	c.buf = make(map[string]*Entry)
	c.mu.Unlock()

	upserts := make([]store.ErrorLogUpsert, len(drained))
	for i, e := range drained {
		masterVer := ""
		if e.Source == store.ErrorSourceMaster {
			masterVer = buildinfo.Version
		}
		upserts[i] = store.ErrorLogUpsert{
			Source:        e.Source,
			NodeID:        e.NodeID,
			Level:         e.Level,
			Component:     e.Component,
			Message:       e.Message,
			Fingerprint:   e.Fingerprint,
			Count:         e.Count,
			FirstAt:       e.FirstAt,
			LastAt:        e.LastAt,
			LastRequestID: e.LastRequestID,
			Detail:        e.Detail,
			MasterVersion: masterVer,
			AgentVersion:  e.AgentVersion,
		}
	}

	writeCtx, cancel := context.WithTimeout(WithSkipCollector(ctx), 5*time.Second)
	defer cancel()

	results, err := c.store.UpsertErrorLogs(writeCtx, upserts)
	if err != nil {
		// 写库失败时合并放回缓冲（遵守上限），避免条目丢失
		c.mu.Lock()
		for _, e := range drained {
			c.mergeLocked(e)
		}
		c.mu.Unlock()
		return err
	}

	// 评估系统错误告警（仅对 error 级触发）
	if c.emitAlert != nil {
		for i, res := range results {
			e := drained[i]
			if e.Level == "error" {
				c.maybeEmitAlert(writeCtx, e, res)
			}
		}
	}
	return nil
}

func dayInt(t time.Time) int32 {
	y, m, d := t.Date()
	return int32(y*10000 + int(m)*100 + d)
}

func (c *Collector) maybeEmitAlert(ctx context.Context, e *Entry, res store.ErrorLogUpsertResult) {
	now := c.now()
	nowMin := now.Unix() / 60
	today := dayInt(now)

	c.alertMu.Lock()
	ring := c.recentHits[e.Fingerprint]
	if ring == nil {
		ring = &burstRing{}
		c.recentHits[e.Fingerprint] = ring
	}
	delta := int32(e.Count)
	if e.Count > 1000 {
		delta = 1000
	}
	windowTotal := ring.add(nowMin, delta)
	burst := windowTotal > burstThreshold

	shouldAlert := res.IsNew || burst
	if shouldAlert {
		if c.lastAlertDay[e.Fingerprint] == today {
			shouldAlert = false
		} else {
			c.lastAlertDay[e.Fingerprint] = today
		}
	}
	if len(c.recentHits) > alertMapPruneThreshold &&
		(len(c.recentHits) > alertMapHardCap || now.Sub(c.lastRecentPrune) >= alertPruneMinInterval) {
		c.lastRecentPrune = now
		for k, r := range c.recentHits {
			if nowMin-r.lastMin >= burstWindowMin {
				delete(c.recentHits, k)
			}
		}
		if len(c.recentHits) > alertMapHardCap {
			for k := range c.recentHits {
				if k == e.Fingerprint {
					continue
				}
				delete(c.recentHits, k)
				if len(c.recentHits) <= alertMapPruneThreshold {
					break
				}
			}
		}
	}
	if len(c.lastAlertDay) > alertMapPruneThreshold &&
		(len(c.lastAlertDay) > alertMapHardCap || now.Sub(c.lastAlertPrune) >= alertPruneMinInterval) {
		c.lastAlertPrune = now
		for k, d := range c.lastAlertDay {
			if d != today {
				delete(c.lastAlertDay, k)
			}
		}
		if len(c.lastAlertDay) > alertMapHardCap {
			for k := range c.lastAlertDay {
				if k == e.Fingerprint {
					continue
				}
				delete(c.lastAlertDay, k)
				if len(c.lastAlertDay) <= alertMapPruneThreshold {
					break
				}
			}
		}
	}
	c.alertMu.Unlock()

	if !shouldAlert {
		return
	}

	subjectName := "主控"
	subjectKind := "system"
	subjectID := "master"
	if e.Source == store.ErrorSourceAgent {
		subjectKind = "node"
		subjectID = strconv.FormatInt(e.NodeID, 10)
		if e.NodeName != "" {
			subjectName = e.NodeName
		} else {
			subjectName = fmt.Sprintf("服务器 #%d", e.NodeID)
		}
	} else if e.Source == store.ErrorSourceWeb {
		subjectName = "前端网页"
		subjectID = "web"
	}

	reason := "首次出现 Error 级问题"
	if !res.IsNew && burst {
		reason = "10 分钟内高频出现"
	}
	fields := map[string]string{
		"来源":   e.Source,
		"触发原因": reason,
		"累计次数": strconv.FormatInt(res.Count, 10),
	}
	if e.Component != "" {
		fields["组件"] = e.Component
	}
	if e.LastRequestID != "" {
		fields["请求编号"] = e.LastRequestID
	}

	c.emitAlert(ctx, alerts.Event{
		Type:     alerts.EventSystemError,
		Severity: alerts.SeverityCritical,
		Subject: alerts.Subject{
			Kind: subjectKind,
			ID:   subjectID,
			Name: subjectName,
		},
		Message:  e.Message,
		Fields:   fields,
		DedupKey: fmt.Sprintf("sys_err:%s:%d", e.Fingerprint, today),
	})
}

// ---------- slog.Handler 接口实现 ----------

// Handler 返回可挂载到 logx.DynamicFanout 的 slog.Handler。
func (c *Collector) Handler() slog.Handler {
	return &slogHandler{c: c}
}

type slogHandler struct {
	c      *Collector
	attrs  []slog.Attr
	groups []string
}

func (h *slogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.c == nil || h.c.closed.Load() {
		return false
	}
	if level < slog.LevelWarn {
		return false
	}
	if ctx != nil && ctx.Value(skipCollectorKey{}) != nil {
		return false
	}
	return true
}

func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	if !h.Enabled(ctx, r.Level) {
		return nil
	}
	lvl := "warn"
	if r.Level >= slog.LevelError {
		lvl = "error"
	}

	var (
		component  string
		opName     string
		errSummary string
		panicText  string
		requestID  string
		nodeID     int64
		detailMap  = make(map[string]any)
		stackText  string
	)

	collectAttr := func(a slog.Attr) {
		a = logx.ReplaceAttr(h.groups, a)
		k := a.Key
		if k == "" {
			return
		}
		v := attrValueString(a.Value)
		switch k {
		case "op":
			opName = v
			if component == "" {
				component = v
			}
			detailMap[k] = v
		case "component", "module":
			if component == "" {
				component = v
			}
			detailMap[k] = v
		case "err", "error":
			if errSummary == "" {
				errSummary = v
			}
			detailMap[k] = v
		case "panic":
			panicText = v
			detailMap[k] = v
		case "request_id":
			requestID = v
			detailMap[k] = v
		case "node_id":
			if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
				nodeID = id
			}
			detailMap[k] = v
		case "stack":
			stackText = v
		default:
			detailMap[k] = v
		}
	}

	for _, a := range h.attrs {
		collectAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collectAttr(a)
		return true
	})

	// 构造一眼能看懂的标题：
	// - serverError("http server error") → "op: err"
	// - panic("http handler panic recovered") → "http.panic: <panic>"
	// - 其他带 err 的 Warn/Error → "msg: err"
	title := strings.TrimSpace(r.Message)
	switch title {
	case "http server error":
		switch {
		case opName != "" && errSummary != "":
			title = opName + ": " + errSummary
		case opName != "":
			title = opName
		case errSummary != "":
			title = errSummary
		}
	case "http handler panic recovered":
		if panicText != "" {
			title = "http.panic: " + panicText
		}
	default:
		if errSummary != "" && !strings.Contains(title, errSummary) {
			title = title + ": " + logx.TruncateUTF8(errSummary, 200)
		}
	}

	var detailStr string
	if len(detailMap) > 0 {
		if b, err := json.Marshal(detailMap); err == nil {
			detailStr = string(b)
		}
	}
	if stackText != "" {
		if detailStr != "" {
			detailStr += "\n\n" + stackText
		} else {
			detailStr = stackText
		}
	}

	ts := r.Time.Unix()
	if ts <= 0 {
		ts = h.c.now().Unix()
	}

	h.c.Record(Entry{
		Source:        store.ErrorSourceMaster,
		NodeID:        nodeID,
		Level:         lvl,
		Component:     component,
		Message:       title,
		Count:         1,
		FirstAt:       ts,
		LastAt:        ts,
		LastRequestID: requestID,
		Detail:        detailStr,
	})
	return nil
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(merged, h.attrs)
	copy(merged[len(h.attrs):], attrs)
	return &slogHandler{
		c:      h.c,
		attrs:  merged,
		groups: append([]string(nil), h.groups...),
	}
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	groups := make([]string, len(h.groups)+1)
	copy(groups, h.groups)
	groups[len(h.groups)] = name
	return &slogHandler{
		c:      h.c,
		attrs:  append([]slog.Attr(nil), h.attrs...),
		groups: groups,
	}
}

func attrValueString(v slog.Value) string {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return strconv.FormatInt(v.Int64(), 10)
	case slog.KindUint64:
		return strconv.FormatUint(v.Uint64(), 10)
	case slog.KindBool:
		return strconv.FormatBool(v.Bool())
	case slog.KindFloat64:
		return strconv.FormatFloat(v.Float64(), 'f', -1, 64)
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().Format(time.RFC3339)
	default:
		return fmt.Sprint(v.Any())
	}
}
