package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"syscall"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func generateTestCert(t *testing.T, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "zproxy-test",
			Organization: []string{"ZProxy Test CA"},
		},
		Issuer: pkix.Name{
			CommonName: "ZProxy Test CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}, pool
}

func startCustomTLSServer(t *testing.T, handler http.Handler, tlsCfg *tls.Config, enableH2 bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = enableH2
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestRunReality_Cases(t *testing.T) {
	okCert, okPool := generateTestCert(t, []string{"good.example.com"}, []net.IP{net.ParseIP("127.0.0.1")})
	mismatchCert, mismatchPool := generateTestCert(t, []string{"other.example.com"}, nil)

	// 合并 CA 池以便测试证书匹配与域名不匹配
	pool := okPool
	if mismatchCert.Leaf != nil {
		pool.AddCert(mismatchCert.Leaf)
	}
	_ = mismatchPool

	// 1. 合格目标：TLS 1.3 + X25519 + H2 + 有效证书 + 200 OK
	srvGood := startCustomTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), &tls.Config{
		Certificates: []tls.Certificate{okCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}, true)

	// 2. 不支持 TLS 1.3（仅 TLS 1.2）
	srvTLS12 := startCustomTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), &tls.Config{
		Certificates: []tls.Certificate{okCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}, true)

	// 3. 不支持 H2（仅 http/1.1）
	srvNoH2 := startCustomTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), &tls.Config{
		Certificates: []tls.Certificate{okCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}, false)

	// 4. 证书不匹配（SAN 不含 127.0.0.1）
	srvMismatch := startCustomTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), &tls.Config{
		Certificates: []tls.Certificate{mismatchCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}, true)

	// 5. 3xx 跳转（H2）
	srvRedirect := startCustomTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com/landing", http.StatusMovedPermanently)
	}), &tls.Config{
		Certificates: []tls.Certificate{okCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}, true)

	// 6. 握手超时（accept 后挂起不回复）
	hangLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hang: %v", err)
	}
	defer hangLn.Close()
	go func() {
		for {
			c, err := hangLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()

	// 7. 拒绝连接（关闭的端口）
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	resp := RunReality(context.Background(), wire.ProbeRun{
		Kind: wire.ProbeKindRealityDest,
		Targets: []string{
			srvGood.Listener.Addr().String(),
			srvTLS12.Listener.Addr().String(),
			srvNoH2.Listener.Addr().String(),
			srvMismatch.Listener.Addr().String(),
			srvRedirect.Listener.Addr().String(),
			hangLn.Addr().String(),
			closedAddr,
		},
		TimeoutSec: 10,
	}, wire.OutboundSpec{DisableIPv6: true}, RealityOptions{
		RootCAs:          pool,
		PerTargetTimeout: 500 * time.Millisecond,
		HTTPTimeout:      2 * time.Second,
	})

	if resp.Kind != wire.ProbeKindRealityDest {
		t.Fatalf("unexpected kind: %q", resp.Kind)
	}
	if len(resp.Reality) != 7 {
		t.Fatalf("expected 7 results, got %d", len(resp.Reality))
	}

	// 1. good
	r0 := resp.Reality[0]
	if !r0.Suitable || !r0.TLS13 || !r0.H2 || !r0.X25519 || !r0.CertMatch || r0.Error != "" {
		t.Errorf("good server mismatch: %+v", r0)
	}
	if r0.Issuer == "" || len(r0.CertNames) == 0 || r0.IP != "127.0.0.1" {
		t.Errorf("good server metadata missing: %+v", r0)
	}

	// 2. TLS 1.2 only
	r1 := resp.Reality[1]
	if r1.Suitable || r1.TLS13 || r1.Error != "tls" {
		t.Errorf("tls12 server expected suitable=false tls13=false error=tls, got %+v", r1)
	}

	// 3. no H2
	r2 := resp.Reality[2]
	if r2.Suitable || !r2.TLS13 || r2.H2 || !r2.X25519 || !r2.CertMatch || r2.Error != "" {
		t.Errorf("no-h2 server mismatch: %+v", r2)
	}

	// 4. cert mismatch
	r3 := resp.Reality[3]
	if r3.Suitable || r3.CertMatch || !r3.TLS13 {
		t.Errorf("cert mismatch server expected suitable=false cert_match=false tls13=true, got %+v", r3)
	}

	// 5. redirect
	r4 := resp.Reality[4]
	if !r4.Suitable || r4.Redirect != "https://other.example.com/landing" {
		t.Errorf("redirect server expected suitable=true redirect=https://other.example.com/landing, got %+v", r4)
	}

	// 6. timeout
	r5 := resp.Reality[5]
	if r5.Suitable || r5.Error != "timeout" {
		t.Errorf("timeout server expected error=timeout, got %+v", r5)
	}

	// 7. refused
	r6 := resp.Reality[6]
	if r6.Suitable || r6.Error != "refused" {
		t.Errorf("closed port expected error=refused, got %+v", r6)
	}
}

// ---------- 假时钟与 E6 调度器测试 ----------

type fakeTimer struct {
	clock    *fakeClock
	deadline time.Time
	ch       chan time.Time
	active   bool
}

func (ft *fakeTimer) C() <-chan time.Time { return ft.ch }

func (ft *fakeTimer) Stop() bool {
	ft.clock.mu.Lock()
	defer ft.clock.mu.Unlock()
	was := ft.active
	ft.active = false
	return was
}

func (ft *fakeTimer) Reset(d time.Duration) bool {
	ft.clock.mu.Lock()
	defer ft.clock.mu.Unlock()
	was := ft.active
	ft.deadline = ft.clock.now.Add(d)
	ft.active = true
	return was
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (fc *fakeClock) Now() time.Time {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.now
}

func (fc *fakeClock) NewTimer(d time.Duration) Timer {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	ft := &fakeTimer{
		clock:    fc,
		deadline: fc.now.Add(d),
		ch:       make(chan time.Time, 1),
		active:   true,
	}
	fc.timers = append(fc.timers, ft)
	return ft
}

func (fc *fakeClock) activeTimers() int {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	n := 0
	for _, ft := range fc.timers {
		if ft.active {
			n++
		}
	}
	return n
}

func (fc *fakeClock) Advance(d time.Duration) {
	fc.mu.Lock()
	fc.now = fc.now.Add(d)
	now := fc.now
	var ready []*fakeTimer
	for _, ft := range fc.timers {
		if ft.active && !ft.deadline.After(now) {
			ft.active = false
			ready = append(ready, ft)
		}
	}
	fc.mu.Unlock()
	for _, ft := range ready {
		select {
		case ft.ch <- now:
		default:
		}
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

func TestScheduler_DistributionAndSummary(t *testing.T) {
	start := time.Unix(1700000000, 0)
	clk := newFakeClock(start)

	var (
		mu       sync.Mutex
		dialLog  = map[string][]int64{} // addr -> offset seconds from start
		reports  []wire.ProbeReport
		t1Idx    int
		t1Lats   = []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 14 * time.Millisecond, 24 * time.Millisecond}
	)

	dialFn := func(ctx context.Context, addr string, outbound wire.OutboundSpec) (time.Duration, error) {
		mu.Lock()
		defer mu.Unlock()
		off := int64(clk.Now().Sub(start) / time.Second)
		dialLog[addr] = append(dialLog[addr], off)
		if addr == "t1:443" {
			d := t1Lats[t1Idx%len(t1Lats)]
			t1Idx++
			return d, nil
		}
		return 0, syscall.ECONNREFUSED
	}

	sched := NewScheduler(func(rep wire.ProbeReport) {
		mu.Lock()
		reports = append(reports, rep)
		mu.Unlock()
	}, WithClock(clk), WithDialFunc(dialFn))
	defer sched.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Interval=60s, Count=4 -> step=15s, 2 个目标错开 0s 和 7.5s
	sched.Apply(ctx, &wire.ProbeSpec{
		IntervalSec: 60,
		Count:       4,
		Targets: []wire.ProbeTarget{
			{ID: 1, Addr: "t1:443"},
			{ID: 2, Addr: "t2:443"},
		},
	}, wire.OutboundSpec{})

	// 等待 t1 立即完成第一次探测（offset=0），以及 3 个活跃 timer（t1 step、t2 initialDelay、flush）
	waitUntil(t, time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(dialLog["t1:443"]) == 1 && clk.activeTimers() >= 3
	})

	// 逐步推进 60 秒（每次推进 1 秒，确保所有 timer 依次触发并重置）
	for sec := 1; sec <= 60; sec++ {
		clk.Advance(time.Second)
		time.Sleep(3 * time.Millisecond)
	}

	waitUntil(t, time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(reports) >= 1
	})

	mu.Lock()
	rep := reports[0]
	t1Times := append([]int64(nil), dialLog["t1:443"]...)
	t2Times := append([]int64(nil), dialLog["t2:443"]...)
	mu.Unlock()

	if len(t1Times) < 4 || len(t2Times) < 4 {
		t.Fatalf("expected >=4 probes per target, got t1=%v t2=%v", t1Times, t2Times)
	}
	// 检查错开：t1 在 0s 启动，t2 在 ~7-8s 启动
	if t1Times[0] != 0 || t2Times[0] < 7 || t2Times[0] > 8 {
		t.Errorf("targets should be staggered: t1=%v t2=%v", t1Times, t2Times)
	}

	if len(rep.Results) != 2 {
		t.Fatalf("expected 2 results in report, got %+v", rep.Results)
	}
	r1 := rep.Results[0]
	if r1.TargetID != 1 || r1.Sent < 4 || r1.Lost != 0 || r1.Error != "" {
		t.Errorf("unexpected t1 summary: %+v", r1)
	}
	// t1 样本为 [10, 20, 14, 24] -> min=10, max=24, avg=17, jitter=(|20-10|+|14-20|+|24-14|)/3 = 26/3 = 8.67
	if r1.Sent == 4 {
		if r1.MinMs != 10 || r1.MaxMs != 24 || r1.AvgMs != 17 || math.Abs(r1.JitterMs-8.67) > 0.02 {
			t.Errorf("unexpected t1 stats: %+v", r1)
		}
	}

	r2 := rep.Results[1]
	if r2.TargetID != 2 || r2.Sent != r2.Lost || r2.Error != "refused" {
		t.Errorf("unexpected t2 all-failed summary: %+v", r2)
	}
}

func TestScheduler_IncrementalUpdateDoesNotRestartUnchanged(t *testing.T) {
	var (
		mu    sync.Mutex
		dials = map[string]int{}
	)
	dialFn := func(ctx context.Context, addr string, outbound wire.OutboundSpec) (time.Duration, error) {
		mu.Lock()
		dials[addr]++
		mu.Unlock()
		return 5 * time.Millisecond, nil
	}

	clk := newFakeClock(time.Unix(1700000000, 0))
	sched := NewScheduler(func(wire.ProbeReport) {}, WithClock(clk), WithDialFunc(dialFn))
	defer sched.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 初始目标 1、2
	sched.Apply(ctx, &wire.ProbeSpec{
		IntervalSec: 60,
		Count:       5,
		Targets: []wire.ProbeTarget{
			{ID: 1, Addr: "keep:443"},
			{ID: 2, Addr: "remove:443"},
		},
	}, wire.OutboundSpec{})

	sched.mu.Lock()
	origWorker1 := sched.workers[1]
	sched.mu.Unlock()
	if origWorker1 == nil {
		t.Fatal("worker 1 not created")
	}

	// 增量更新：保留 1，删除 2，新增 3
	sched.Apply(ctx, &wire.ProbeSpec{
		IntervalSec: 60,
		Count:       5,
		Targets: []wire.ProbeTarget{
			{ID: 1, Addr: "keep:443"},
			{ID: 3, Addr: "added:443"},
		},
	}, wire.OutboundSpec{})

	sched.mu.Lock()
	afterWorker1 := sched.workers[1]
	_, has2 := sched.workers[2]
	afterWorker3 := sched.workers[3]
	sched.mu.Unlock()

	if afterWorker1 != origWorker1 {
		t.Fatal("unchanged target worker 1 was restarted")
	}
	if has2 {
		t.Fatal("removed target worker 2 still exists")
	}
	if afterWorker3 == nil {
		t.Fatal("new target worker 3 was not created")
	}
}

func TestSummarizeSamples_JitterAndErrors(t *testing.T) {
	// 混合成功和失败
	res := SummarizeSamples(10, []sample{
		{ok: true, latencyMs: 10},
		{ok: false, errCode: "timeout"},
		{ok: true, latencyMs: 30},
		{ok: true, latencyMs: 20},
	})
	if res.Sent != 4 || res.Lost != 1 || res.Error != "" {
		t.Fatalf("unexpected counts/err: %+v", res)
	}
	if res.MinMs != 10 || res.MaxMs != 30 || res.AvgMs != 20 {
		t.Fatalf("unexpected min/max/avg: %+v", res)
	}
	// ok 序列 [10, 30, 20] -> |30-10|=20, |20-30|=10 -> jitter = 15
	if res.JitterMs != 15 {
		t.Fatalf("expected jitter 15, got %v", res.JitterMs)
	}

	// 全部失败
	failRes := SummarizeSamples(11, []sample{
		{ok: false, errCode: "timeout"},
		{ok: false, errCode: "refused"},
	})
	if failRes.Sent != 2 || failRes.Lost != 2 || failRes.Error != "refused" || failRes.AvgMs != 0 {
		t.Fatalf("unexpected all-fail summary: %+v", failRes)
	}

	// 分类错误检查
	if got := classifyError(context.DeadlineExceeded, false); got != "timeout" {
		t.Errorf("deadline -> %q", got)
	}
	if got := classifyError(errors.New("handshake failure"), true); got != "tls" {
		t.Errorf("tls err -> %q", got)
	}
}
