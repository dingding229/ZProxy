package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaintenanceDrainTimeout = 30 * time.Second
	defaultWriteBodyReadTimeout    = 15 * time.Second
)

// ErrRestoreDrainTimeout 表示数据库恢复维护排空在途操作超时，已取消维护并恢复正常服务（N18）。
var ErrRestoreDrainTimeout = errors.New("server: timed out draining in-flight operations before restore")

// restoreWriteBarrier 在数据库恢复前停止接收新的写请求与登录签发，并在独立截止时间内排空在途操作（R2-06/N18）。
type restoreWriteBarrier struct {
	mu           sync.Mutex
	maintaining  bool
	inFlight     int
	inFlightCats map[string]int
	drained      chan struct{}
	drainTimeout time.Duration
	log          *slog.Logger
}

func newRestoreWriteBarrier(log *slog.Logger) *restoreWriteBarrier {
	return &restoreWriteBarrier{
		inFlightCats: make(map[string]int),
		drainTimeout: defaultMaintenanceDrainTimeout,
		log:          log,
	}
}

func (b *restoreWriteBarrier) AcquireCategory(category string) (func(), bool) {
	if b == nil {
		return func() {}, true
	}
	if category == "" {
		category = "write"
	}
	b.mu.Lock()
	if b.maintaining {
		b.mu.Unlock()
		return nil, false
	}
	b.inFlight++
	if b.inFlightCats == nil {
		b.inFlightCats = make(map[string]int)
	}
	b.inFlightCats[category]++
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.inFlight--
			if b.inFlightCats[category] <= 1 {
				delete(b.inFlightCats, category)
			} else {
				b.inFlightCats[category]--
			}
			if b.inFlight == 0 && b.drained != nil {
				close(b.drained)
				b.drained = nil
			}
			b.mu.Unlock()
		})
	}, true
}

func (b *restoreWriteBarrier) BeginMaintenance(ctx context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.maintaining = true
	if b.inFlight == 0 {
		b.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	b.drained = ch
	timeout := b.drainTimeout
	b.mu.Unlock()

	if timeout <= 0 {
		timeout = defaultMaintenanceDrainTimeout
	}
	drainCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case <-ch:
		return nil
	case <-drainCtx.Done():
		b.mu.Lock()
		b.maintaining = false
		if b.drained == ch {
			b.drained = nil
		}
		remaining := make([]string, 0, len(b.inFlightCats))
		for cat, cnt := range b.inFlightCats {
			remaining = append(remaining, fmt.Sprintf("%s=%d", cat, cnt))
		}
		total := b.inFlight
		log := b.log
		b.mu.Unlock()

		sort.Strings(remaining)
		if log != nil {
			log.Warn("restore maintenance drain timed out; cancelled maintenance and resumed service",
				"timeout", timeout,
				"remaining_total", total,
				"remaining_categories", remaining,
				"err", drainCtx.Err(),
			)
		}
		if errors.Is(drainCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Errorf("%w (remaining: %s)", ErrRestoreDrainTimeout, strings.Join(remaining, ", "))
		}
		return drainCtx.Err()
	}
}

func (b *restoreWriteBarrier) EndMaintenance() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.maintaining = false
	b.drained = nil
	b.mu.Unlock()
}

// restoreBgJobTracker 跟踪由 HTTP 请求派生的有状态后台作业（如批量升级，N07）：
// 恢复前取消旧代次 context 并带独立超时排空在途作业，防止旧代后台任务继续写新库或向节点下发命令。
type restoreBgJobTracker struct {
	mu           sync.Mutex
	baseCtx      context.Context
	genCtx       context.Context
	genCancel    context.CancelFunc
	maintaining  bool
	inFlight     int
	inFlightCats map[string]int
	drained      chan struct{}
	drainTimeout time.Duration
	log          *slog.Logger
}

func newRestoreBgJobTracker(baseCtx context.Context, log *slog.Logger) *restoreBgJobTracker {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	genCtx, genCancel := context.WithCancel(baseCtx)
	return &restoreBgJobTracker{
		baseCtx:      baseCtx,
		genCtx:       genCtx,
		genCancel:    genCancel,
		inFlightCats: make(map[string]int),
		drainTimeout: defaultMaintenanceDrainTimeout,
		log:          log,
	}
}

func (t *restoreBgJobTracker) TryStart(category string) (context.Context, func(), bool) {
	if t == nil {
		return context.Background(), func() {}, true
	}
	if category == "" {
		category = "bg_job"
	}
	t.mu.Lock()
	if t.maintaining {
		t.mu.Unlock()
		return nil, nil, false
	}
	ctx := t.genCtx
	t.inFlight++
	t.inFlightCats[category]++
	t.mu.Unlock()

	var once sync.Once
	done := func() {
		once.Do(func() {
			t.mu.Lock()
			t.inFlight--
			if t.inFlightCats[category] <= 1 {
				delete(t.inFlightCats, category)
			} else {
				t.inFlightCats[category]--
			}
			if t.inFlight == 0 && t.drained != nil {
				close(t.drained)
				t.drained = nil
			}
			t.mu.Unlock()
		})
	}
	return ctx, done, true
}

func (t *restoreBgJobTracker) BeginMaintenance(ctx context.Context) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	t.maintaining = true
	cancelOld := t.genCancel
	if t.inFlight == 0 {
		t.mu.Unlock()
		if cancelOld != nil {
			cancelOld()
		}
		return nil
	}
	ch := make(chan struct{})
	t.drained = ch
	timeout := t.drainTimeout
	t.mu.Unlock()

	if cancelOld != nil {
		cancelOld()
	}
	if timeout <= 0 {
		timeout = defaultMaintenanceDrainTimeout
	}
	drainCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case <-ch:
		return nil
	case <-drainCtx.Done():
		t.mu.Lock()
		t.maintaining = false
		if t.drained == ch {
			t.drained = nil
		}
		t.genCtx, t.genCancel = context.WithCancel(t.baseCtx)
		remaining := make([]string, 0, len(t.inFlightCats))
		for cat, cnt := range t.inFlightCats {
			remaining = append(remaining, fmt.Sprintf("%s=%d", cat, cnt))
		}
		total := t.inFlight
		log := t.log
		t.mu.Unlock()

		sort.Strings(remaining)
		if log != nil {
			log.Warn("restore background job drain timed out; cancelled maintenance and resumed service",
				"timeout", timeout,
				"remaining_total", total,
				"remaining_categories", remaining,
				"err", drainCtx.Err(),
			)
		}
		if errors.Is(drainCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Errorf("%w (remaining bg jobs: %s)", ErrRestoreDrainTimeout, strings.Join(remaining, ", "))
		}
		return drainCtx.Err()
	}
}

func (t *restoreBgJobTracker) EndMaintenance() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.maintaining = false
	t.drained = nil
	t.genCtx, t.genCancel = context.WithCancel(t.baseCtx)
	t.mu.Unlock()
}

// preReadBoundedBody 在进入恢复写屏障之前先按上限与读超时读取普通写请求体（N18），
// 避免慢速客户端在网络读阶段长期占用写屏障票据阻塞恢复排空。
func (s *Server) preReadBoundedBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	limit := s.requestBodyLimit(r)
	if r.ContentLength > limit {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
		return false
	}
	timeout := s.writeBodyReadTimeout
	if timeout <= 0 {
		timeout = defaultWriteBodyReadTimeout
	}
	rc := http.NewResponseController(w)
	deadlineSet := rc.SetReadDeadline(time.Now().Add(timeout)) == nil
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	_ = r.Body.Close()
	if deadlineSet {
		_ = rc.SetReadDeadline(time.Time{})
	}
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			writeError(w, http.StatusRequestTimeout, "request_timeout", "request body read timed out")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read request body")
		return false
	}
	if int64(len(raw)) > limit {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	return true
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	body := r.Body
	if _, ok := body.(*maxBytesBodyTracker); !ok {
		body = http.MaxBytesReader(nil, body, defaultMaxBodyBytes)
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// decodeOptionalJSON 解析可选的 JSON 请求体（支持 Content-Length 未知的 chunked 传输；空请求体视作未传参数）。
func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	body := r.Body
	if _, ok := body.(*maxBytesBodyTracker); !ok {
		body = http.MaxBytesReader(nil, body, defaultMaxBodyBytes)
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
