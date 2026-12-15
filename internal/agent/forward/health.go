package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"zproxy/internal/wire"
)

const (
	defaultHealthInterval = 10 * time.Second
	defaultHealthTimeout  = 3 * time.Second
	unhealthyThreshold    = 2 // 连续 2 次失败判为不健康
	healthyThreshold      = 1 // 1 次成功即恢复
)

type targetProbeState struct {
	addr         string
	consecFail   int
	unhealthy    bool
	lastOK       bool
	lastErr      string
	lastLatency  int
	lastChecked  int64
	hasSample    bool
}

// HealthChecker 管理单条转发规则的周期健康探测状态机。
type HealthChecker struct {
	forwardID int64
	network   string
	dns       *DNSCache
	balancer  *Balancer
	interval  time.Duration
	timeout   time.Duration
	now           func() time.Time
	dialFn        func(ctx context.Context, addr string) (net.Conn, error)
	sendThroughFn func() (netip.Addr, bool)

	mu      sync.Mutex
	enabled bool
	targets []string
	states  map[string]*targetProbeState

	cancel context.CancelFunc
	done   chan struct{}
}

type HealthOption func(*HealthChecker)

func WithHealthDial(fn func(ctx context.Context, addr string) (net.Conn, error)) HealthOption {
	return func(h *HealthChecker) {
		if fn != nil {
			h.dialFn = fn
		}
	}
}

func WithHealthSendThrough(fn func() (netip.Addr, bool)) HealthOption {
	return func(h *HealthChecker) {
		if fn != nil {
			h.sendThroughFn = fn
		}
	}
}

func NewHealthChecker(
	forwardID int64,
	network string,
	dns *DNSCache,
	balancer *Balancer,
	opts ...HealthOption,
) *HealthChecker {
	h := &HealthChecker{
		forwardID: forwardID,
		network:   network,
		dns:       dns,
		balancer:  balancer,
		interval:  defaultHealthInterval,
		timeout:   defaultHealthTimeout,
		now:       time.Now,
		states:    make(map[string]*targetProbeState),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// Configure 原地更新健康检查开关与目标集合，保留已有目标的连续失败计数与状态。
func (h *HealthChecker) Configure(ctx context.Context, enabled bool, targets []wire.ForwardTarget) {
	h.mu.Lock()
	wasRunning := h.cancel != nil
	if !enabled {
		h.enabled = false
		h.targets = nil
		h.states = make(map[string]*targetProbeState)
		cancel := h.cancel
		done := h.done
		h.cancel = nil
		h.done = nil
		h.mu.Unlock()
		if cancel != nil {
			cancel()
			<-done
		}
		if h.balancer != nil {
			h.balancer.ResetHealth()
		}
		return
	}

	nextTargets := make([]string, 0, len(targets))
	seen := make(map[string]bool, len(targets))
	nextStates := make(map[string]*targetProbeState, len(targets))
	for _, t := range targets {
		if seen[t.Addr] {
			continue
		}
		seen[t.Addr] = true
		nextTargets = append(nextTargets, t.Addr)
		if old, ok := h.states[t.Addr]; ok {
			nextStates[t.Addr] = old
		} else {
			nextStates[t.Addr] = &targetProbeState{addr: t.Addr}
		}
	}
	h.enabled = true
	h.targets = nextTargets
	h.states = nextStates

	if !wasRunning {
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		h.cancel = cancel
		h.done = done
		h.mu.Unlock()
		go h.loop(runCtx, done)
		return
	}
	h.mu.Unlock()
}

func (h *HealthChecker) Stop() {
	h.mu.Lock()
	cancel := h.cancel
	done := h.done
	h.cancel = nil
	h.done = nil
	h.enabled = false
	h.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (h *HealthChecker) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	// 启动后立即探测一次，避免首轮等待 10 秒
	h.ProbeOnce(ctx)

	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.ProbeOnce(ctx)
		}
	}
}

// ProbeOnce 对当前所有目标执行一轮探测并推进健康状态机。
func (h *HealthChecker) ProbeOnce(ctx context.Context) {
	h.mu.Lock()
	if !h.enabled || len(h.targets) == 0 {
		h.mu.Unlock()
		return
	}
	targets := append([]string(nil), h.targets...)
	h.mu.Unlock()

	type probeRes struct {
		addr      string
		ok        bool
		errCode   string
		latencyMs int
		checkedAt int64
	}
	results := make([]probeRes, len(targets))
	var wg sync.WaitGroup
	for i, addr := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			start := time.Now()
			pctx, cancel := context.WithTimeout(ctx, h.timeout)
			err := h.probeTarget(pctx, target)
			cancel()
			lat := int(time.Since(start).Milliseconds())
			if lat < 0 {
				lat = 0
			}
			results[idx] = probeRes{
				addr:      target,
				ok:        err == nil,
				errCode:   classifyProbeError(err),
				latencyMs: lat,
				checkedAt: h.now().Unix(),
			}
		}(i, addr)
	}
	wg.Wait()

	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.enabled {
		return
	}
	for _, r := range results {
		st, ok := h.states[r.addr]
		if !ok {
			continue
		}
		st.hasSample = true
		st.lastOK = r.ok
		st.lastErr = r.errCode
		st.lastLatency = r.latencyMs
		st.lastChecked = r.checkedAt

		if r.ok {
			st.consecFail = 0
			st.unhealthy = false
		} else {
			st.consecFail++
			if st.consecFail >= unhealthyThreshold {
				st.unhealthy = true
			}
		}
		if h.balancer != nil {
			h.balancer.SetHealthy(r.addr, !st.unhealthy)
		}
	}
}

func (h *HealthChecker) probeTarget(ctx context.Context, target string) error {
	if h.network == wire.ForwardNetUDP {
		// 纯 UDP 规则只做 DNS 解析检查（不走过期缓存），并校验与 send_through 地址族一致
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return err
		}
		var addrs []netip.Addr
		if h.dns != nil {
			addrs, err = h.dns.ResolveHost(ctx, host, false)
		} else {
			addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
		if err != nil {
			return err
		}
		if h.sendThroughFn != nil {
			if srcAddr, ok := h.sendThroughFn(); ok {
				want4 := srcAddr.Unmap().Is4()
				matched := false
				for _, a := range addrs {
					if a.Unmap().Is4() == want4 {
						matched = true
						break
					}
				}
				if !matched {
					return fmt.Errorf("%w: local %s vs target %s", ErrAddressFamilyMismatch, srcAddr.String(), target)
				}
			}
		}
		return nil
	}

	if h.dialFn != nil {
		conn, err := h.dialFn(ctx, target)
		if conn != nil {
			_ = conn.Close()
		}
		return err
	}

	var dialAddr string
	if h.dns != nil {
		ap, err := h.dns.ResolveAddrPort(ctx, target)
		if err != nil {
			return err
		}
		dialAddr = ap.String()
	} else {
		dialAddr = target
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", dialAddr)
	if conn != nil {
		_ = conn.Close()
	}
	return err
}

// Snapshot 返回当前健康状态快照，供 Heartbeat.ForwardHealth 上报。
func (h *HealthChecker) Snapshot() (wire.ForwardHealth, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.enabled || len(h.targets) == 0 {
		return wire.ForwardHealth{}, false
	}
	out := make([]wire.TargetHealth, 0, len(h.targets))
	for _, addr := range h.targets {
		st := h.states[addr]
		if st == nil || !st.hasSample {
			continue
		}
		th := wire.TargetHealth{
			Addr:      addr,
			OK:        st.lastOK,
			Error:     st.lastErr,
			LatencyMs: st.lastLatency,
			CheckedAt: st.lastChecked,
		}
		out = append(out, th)
	}
	if len(out) == 0 {
		return wire.ForwardHealth{}, false
	}
	return wire.ForwardHealth{
		ForwardID: h.forwardID,
		Targets:   out,
	}, true
}

// classifyProbeError 将探测错误归类为契约固定的 5 个取值：
// timeout | refused | dns | unreachable | connect。
func classifyProbeError(err error) string {
	if err == nil {
		return ""
	}
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	case errors.As(err, &dnsErr) || errors.Is(err, ErrNoResolvedIP):
		return "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	default:
		return "connect"
	}
}
