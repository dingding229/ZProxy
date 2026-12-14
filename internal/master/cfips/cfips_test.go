package cfips

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/watchdog"
)

func sampleValidLists() ([]string, []string) {
	v4 := []string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
	}
	v6 := []string{
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}
	return v4, v6
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "cfips.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestValidateCIDRs_ValidAndRejections(t *testing.T) {
	baseV4, baseV6 := sampleValidLists()

	// 1. 合法列表通过并规范化排序去重
	v4WithDup := append(append([]string(nil), baseV4...), "173.245.48.5/20")
	prefixes, cidrs, n4, n6, err := ValidateCIDRs(v4WithDup, baseV6)
	if err != nil {
		t.Fatalf("expected valid lists, got %v", err)
	}
	if n4 != len(baseV4) || n6 != len(baseV6) || len(prefixes) != len(baseV4)+len(baseV6) || len(cidrs) != len(prefixes) {
		t.Fatalf("unexpected counts: n4=%d n6=%d prefixes=%d", n4, n6, len(prefixes))
	}

	// 2. IPv4 或 IPv6 为空必须拒绝
	if _, _, _, _, err := ValidateCIDRs(nil, baseV6); err == nil {
		t.Fatal("expected error for empty IPv4 list")
	}
	if _, _, _, _, err := ValidateCIDRs(baseV4, nil); err == nil {
		t.Fatal("expected error for empty IPv6 list")
	}

	// 3. 各种非法输入、过宽网段、私有与保留段必须拒绝
	badV4Cases := []struct {
		name string
		bad  string
	}{
		{"bare_ip", "1.1.1.1"},
		{"garbage", "not-a-cidr/24"},
		{"ipv6_in_v4", "2400:cb00::/32"},
		{"too_broad_v4_0", "0.0.0.0/0"},
		{"too_broad_v4_7", "100.0.0.0/7"},
		{"private_10", "10.1.0.0/16"},
		{"private_172", "172.16.5.0/24"},
		{"private_192", "192.168.1.0/24"},
		{"cgnat", "100.64.1.0/24"},
		{"loopback", "127.0.0.0/8"},
		{"link_local", "169.254.169.0/24"},
		{"multicast", "224.0.0.0/8"},
		{"overlaps_private_172", "172.0.0.0/8"},
	}
	for _, tc := range badV4Cases {
		t.Run("v4_"+tc.name, func(t *testing.T) {
			list := append(append([]string(nil), baseV4...), tc.bad)
			_, _, _, _, err := ValidateCIDRs(list, baseV6)
			var vErr *ValidationError
			if !errors.As(err, &vErr) {
				t.Fatalf("expected ValidationError for %s (%s), got %v", tc.name, tc.bad, err)
			}
		})
	}

	badV6Cases := []struct {
		name string
		bad  string
	}{
		{"bare_ip6", "2400:cb00::1"},
		{"ipv4_in_v6", "104.16.0.0/13"},
		{"ipv4_mapped", "::ffff:104.16.0.0/109"},
		{"too_broad_v6_0", "::/0"},
		{"too_broad_v6_11", "2400::/11"},
		{"ula_fc00", "fd12:3456::/32"},
		{"link_local_fe80", "fe80::/64"},
		{"doc_2001_db8", "2001:db8::/32"},
		{"loopback_v6", "::1/128"},
		{"multicast_v6", "ff02::/16"},
	}
	for _, tc := range badV6Cases {
		t.Run("v6_"+tc.name, func(t *testing.T) {
			list := append(append([]string(nil), baseV6...), tc.bad)
			_, _, _, _, err := ValidateCIDRs(baseV4, list)
			var vErr *ValidationError
			if !errors.As(err, &vErr) {
				t.Fatalf("expected ValidationError for %s (%s), got %v", tc.name, tc.bad, err)
			}
		})
	}

	// 4. 总条数过少（< 内置一半）拒绝
	if _, _, _, _, err := ValidateCIDRs(baseV4[:2], baseV6[:2]); err == nil {
		t.Fatal("expected error for too few CIDRs")
	}

	// 5. 总条数过多（> 200）拒绝
	tooMany := make([]string, 0, MaxCIDRCount+5)
	for i := 0; i < MaxCIDRCount+5; i++ {
		tooMany = append(tooMany, fmt.Sprintf("198.41.%d.0/24", i%250))
	}
	// 生成 > 200 个不重复的公网 /24
	tooMany = tooMany[:0]
	for i := 0; i < MaxCIDRCount+5; i++ {
		tooMany = append(tooMany, fmt.Sprintf("104.%d.%d.0/24", 16+i/256, i%256))
	}
	if _, _, _, _, err := ValidateCIDRs(tooMany, baseV6); err == nil {
		t.Fatal("expected error for > MaxCIDRCount CIDRs")
	}
}

func TestUpdateNow_PrimaryFallbackValidationRetentionAndDiff(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	cfg := &config.Config{TrustedProxiesCloudflare: true}

	baseV4, baseV6 := sampleValidLists()
	extraV4 := "198.42.0.0/20"

	var mode atomic.Int32
	// mode 0: primary 返回与内置完全相同的列表
	// mode 1: primary 返回新增 extraV4、移除 131.0.72.0/22 的列表
	// mode 2: primary 返回 500，fallback API 返回新列表（验证自动回退到 JSON API）
	// mode 3: primary 和 fallback 都返回非法过宽网段（验证保留旧列表并记录 ERROR 日志）
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := mode.Load()
		switch r.URL.Path {
		case "/ips-v4":
			switch m {
			case 0:
				_, _ = w.Write([]byte(strings.Join(baseV4, "\n") + "\n"))
			case 1:
				next := append(append([]string(nil), baseV4[:len(baseV4)-1]...), extraV4)
				_, _ = w.Write([]byte(strings.Join(next, "\n") + "\n"))
			case 2:
				w.WriteHeader(http.StatusInternalServerError)
			case 3:
				_, _ = w.Write([]byte("0.0.0.0/0\n" + strings.Join(baseV4, "\n")))
			}
		case "/ips-v6":
			if m == 2 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(strings.Join(baseV6, "\n") + "\n"))
		case "/api/ips":
			if m == 3 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result": map[string]any{
						"ipv4_cidrs": []string{"10.0.0.0/8"},
						"ipv6_cidrs": baseV6,
					},
				})
				return
			}
			nextV4 := append(append([]string(nil), baseV4...), "198.43.0.0/20")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"ipv4_cidrs": nextV4,
					"ipv6_cidrs": baseV6,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	now := time.Unix(1770000000, 0)
	svc := New(cfg, st, logger,
		WithURLs(ts.URL+"/ips-v4", ts.URL+"/ips-v6", ts.URL+"/api/ips"),
		WithHTTPClient(ts.Client()),
		WithRetry(1, 0),
		WithNow(func() time.Time { return now }),
	)

	// Step 1: 首次拉取与内置内容一致 -> Source 变为 online，但不算内容变更，不写审计日志
	mode.Store(0)
	st0, err := svc.UpdateNow(ctx, "admin")
	if err != nil {
		t.Fatalf("mode 0 UpdateNow: %v", err)
	}
	if st0.Source != SourceOnline || st0.Changed || st0.LastChangedAt != 0 || st0.LastCheckedAt != now.Unix() {
		t.Fatalf("unexpected mode 0 status: %+v", st0)
	}
	logs0, _ := st.ListAuditLogs(ctx, 10, 0)
	if len(logs0) != 0 {
		t.Fatalf("expected 0 audit logs when unchanged, got %d", len(logs0))
	}

	// Step 2: 内容发生真实变化 -> 热更新生效 + 记录审计日志与系统事件（含 added/removed）
	now = now.Add(1 * time.Hour)
	mode.Store(1)
	st1, err := svc.UpdateNow(ctx, "admin")
	if err != nil {
		t.Fatalf("mode 1 UpdateNow: %v", err)
	}
	if !st1.Changed || st1.LastChangedAt != now.Unix() || len(st1.Added) != 1 || st1.Added[0] != extraV4 || len(st1.Removed) != 1 || st1.Removed[0] != "131.0.72.0/22" {
		t.Fatalf("unexpected mode 1 diff: %+v", st1)
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("198.42.0.1")) {
		t.Fatal("expected newly added CIDR 198.42.0.0/20 to be trusted immediately")
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("131.0.72.1")) {
		t.Fatal("expected removed CIDR 131.0.72.0/22 to no longer be trusted")
	}
	logs1, _ := st.ListAuditLogs(ctx, 10, 0)
	if len(logs1) != 1 || logs1[0].Action != "cloudflare_ips.update" || !strings.Contains(logs1[0].DetailJSON, extraV4) {
		t.Fatalf("expected cloudflare_ips.update audit log with %s, got %+v", extraV4, logs1)
	}

	// Step 3: 模拟主控重启，LoadAndApply 必须恢复已保存的在线列表而非回退内置
	cfgRestart := &config.Config{TrustedProxiesCloudflare: true}
	svcRestart := New(cfgRestart, st, logger,
		WithURLs(ts.URL+"/ips-v4", ts.URL+"/ips-v6", ts.URL+"/api/ips"),
		WithHTTPClient(ts.Client()),
		WithRetry(1, 0),
		WithNow(func() time.Time { return now }),
	)
	if err := svcRestart.LoadAndApply(ctx); err != nil {
		t.Fatalf("LoadAndApply: %v", err)
	}
	if !cfgRestart.IsTrustedProxy(netip.MustParseAddr("198.42.0.1")) {
		t.Fatal("expected persisted Cloudflare CIDR to be applied after restart")
	}
	if svcRestart.Status(ctx).Source != SourceOnline {
		t.Fatalf("expected source=online after restart, got %+v", svcRestart.Status(ctx))
	}

	// Step 4: 主源失败 -> 自动回退到 JSON API 备源并更新生效
	now = now.Add(1 * time.Hour)
	mode.Store(2)
	st2, err := svcRestart.UpdateNow(ctx, "system")
	if err != nil {
		t.Fatalf("mode 2 fallback UpdateNow: %v", err)
	}
	if !st2.Changed || !strings.Contains(st2.SourceURL, "/api/ips") || !cfgRestart.IsTrustedProxy(netip.MustParseAddr("198.43.0.1")) {
		t.Fatalf("expected fallback API update to succeed, got %+v", st2)
	}

	// Step 5: 主备源都返回非法网段 -> 拒绝、保留上一次有效列表、写入 last_error 与 ERROR 日志
	now = now.Add(1 * time.Hour)
	mode.Store(3)
	st3, err := svcRestart.UpdateNow(ctx, "system")
	if err == nil {
		t.Fatal("expected mode 3 validation failure")
	}
	if st3.LastError == "" || st3.LastCheckedAt != now.Unix() {
		t.Fatalf("expected last_error and last_checked_at recorded, got %+v", st3)
	}
	if !cfgRestart.IsTrustedProxy(netip.MustParseAddr("198.43.0.1")) {
		t.Fatal("expected previous valid list to remain active after failed update")
	}
	if !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("expected ERROR log for validation failure, got logs: %s", logBuf.String())
	}
}

func TestConcurrentHotReloadAndReads_Race(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	cfg := &config.Config{TrustedProxiesCloudflare: true}
	baseV4, baseV6 := sampleValidLists()

	var toggle atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ips-v4":
			list := append([]string(nil), baseV4...)
			if toggle.Load() {
				list = append(list, "198.44.0.0/20")
			}
			_, _ = w.Write([]byte(strings.Join(list, "\n")))
		case "/ips-v6":
			_, _ = w.Write([]byte(strings.Join(baseV6, "\n")))
		}
	}))
	defer ts.Close()

	svc := New(cfg, st, slog.Default(),
		WithURLs(ts.URL+"/ips-v4", ts.URL+"/ips-v6", ""),
		WithHTTPClient(ts.Client()),
		WithRetry(1, 0),
	)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// 并发读者：不断查询 IsTrustedProxy / DetectedTrustedProxies / Status
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a1 := netip.MustParseAddr("104.16.0.1")
			a2 := netip.MustParseAddr("198.44.0.1")
			for {
				select {
				case <-stop:
					return
				default:
					_ = cfg.IsTrustedProxy(a1)
					_ = cfg.IsTrustedProxy(a2)
					_ = cfg.DetectedTrustedProxies()
					_ = svc.Status(ctx)
				}
			}
		}()
	}

	// 并发写者：交替触发 UpdateNow 和 UpdateTrustedProxiesConfig
	for i := 0; i < 8; i++ {
		toggle.Store(i%2 == 0)
		if _, err := svc.UpdateNow(ctx, "race-test"); err != nil {
			t.Fatalf("UpdateNow iter %d: %v", i, err)
		}
		if err := cfg.UpdateTrustedProxiesConfig(nil, true, i%2 == 1); err != nil {
			t.Fatalf("UpdateTrustedProxiesConfig iter %d: %v", i, err)
		}
	}

	close(stop)
	wg.Wait()
}

func TestPeriodicScheduleAndWatchdog(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	cfg := &config.Config{TrustedProxiesCloudflare: false} // 即使开关关闭也应按周期更新
	baseV4, baseV6 := sampleValidLists()

	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ips-v4":
			hits.Add(1)
			_, _ = w.Write([]byte(strings.Join(baseV4, "\n")))
		case "/ips-v6":
			_, _ = w.Write([]byte(strings.Join(baseV6, "\n")))
		}
	}))
	defer ts.Close()

	wd := watchdog.New(t.TempDir(), slog.Default())
	wd.Register(WatchdogJobName, "Cloudflare 回源 IP 更新", 1*time.Hour, 5*time.Minute)
	watchdog.SetDefault(wd)
	defer watchdog.SetDefault(nil)

	var fakeNow atomic.Int64
	fakeNow.Store(1770000000)

	svc := New(cfg, st, slog.Default(),
		WithURLs(ts.URL+"/ips-v4", ts.URL+"/ips-v6", ""),
		WithHTTPClient(ts.Client()),
		WithRetry(1, 0),
		WithSchedule(10*time.Millisecond, 25*time.Millisecond),
		WithNow(func() time.Time { return time.Unix(fakeNow.Load(), 0) }),
	)

	// 1. 设为 off 时不触发拉取
	if err := st.SetSetting(ctx, SettingInterval, IntervalOff); err != nil {
		t.Fatalf("set off: %v", err)
	}
	svc.Start(ctx)
	time.Sleep(80 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatalf("expected 0 fetches when interval=off, got %d", hits.Load())
	}

	// 2. 改为 daily -> 立刻触发一次拉取（首次 lastCheckedAt=0），且 watchdog 记录运行
	if err := st.SetSetting(ctx, SettingInterval, IntervalDaily); err != nil {
		t.Fatalf("set daily: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 fetch after enabling daily, got %d", hits.Load())
	}

	// 验证 watchdog 任务有运行记录
	found := false
	for _, snap := range wd.Snapshot() {
		if snap.Name == WatchdogJobName && snap.RunCount >= 1 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected watchdog job %q to have RunCount >= 1", WatchdogJobName)
	}

	// 3. 时间只前进 1 小时 -> 不应再次触发；前进 25 小时 -> 再次触发
	fakeNow.Add(3600)
	time.Sleep(80 * time.Millisecond)
	if hits.Load() != 1 {
		t.Fatalf("expected still 1 fetch within 24h window, got %d", hits.Load())
	}
	fakeNow.Add(25 * 3600)
	deadline = time.Now().Add(2 * time.Second)
	for hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if hits.Load() < 2 {
		t.Fatalf("expected 2nd fetch after 25h elapsed, got %d", hits.Load())
	}
}

// startLocalConnectProxy 启动本地 HTTP CONNECT 代理，将所有 CONNECT 隧道转发到 targetAddr，
// 用于在单元测试中真实走 releasesync.BuildProxyHTTPClient 代理路径并验证官方主机名白名单。
func startLocalConnectProxy(t *testing.T, targetAddr string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT supported", http.StatusMethodNotAllowed)
			return
		}
		dst, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = dst.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		src, _, err := hj.Hijack()
		if err != nil {
			_ = dst.Close()
			return
		}
		_, _ = src.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			_, _ = io.Copy(dst, src)
			_ = dst.Close()
		}()
		go func() {
			_, _ = io.Copy(src, dst)
			_ = src.Close()
		}()
	}))
}

func TestProxyAndDirectDownloadPolicy_T04(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	cfg := &config.Config{}

	baseV4, _ := sampleValidLists()
	validBody := strings.Join(baseV4, "\n") + "\n"

	// 本地模拟 Cloudflare HTTPS 上游（覆盖各种重定向、超大响应体与超时场景）
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir-http":
			http.Redirect(w, r, "http://www.cloudflare.com/ok", http.StatusFound)
		case "/redir-evil":
			http.Redirect(w, r, "https://evil.example.com/ips-v4", http.StatusFound)
		case "/redir-allowed":
			http.Redirect(w, r, "https://api.cloudflare.com/ok", http.StatusFound)
		case "/redir-loop":
			http.Redirect(w, r, "https://www.cloudflare.com/redir-loop", http.StatusFound)
		case "/oversize":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxBodyBytes+1024))
		case "/slow":
			time.Sleep(400 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	uParsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream url: %v", err)
	}
	proxySrv := startLocalConnectProxy(t, uParsed.Host)
	defer proxySrv.Close()

	// 配置 agent_release_proxy，验证代理路径与直连路径具有一致的下载安全策略
	if err := st.SetSetting(ctx, releasesync.SettingReleaseProxy, proxySrv.URL); err != nil {
		t.Fatalf("set agent_release_proxy: %v", err)
	}

	svc := New(cfg, st, slog.Default(), WithRetry(1, 0))
	svc.httpTimeout = 200 * time.Millisecond

	cli, cleanup, err := svc.buildHTTPClient(ctx)
	if err != nil {
		t.Fatalf("buildHTTPClient (proxy): %v", err)
	}
	defer cleanup()

	// 仅为本地自签测试证书开启 InsecureSkipVerify，保留 policyRoundTripper 与 CheckRedirect 不变
	prt, ok := cli.Transport.(*policyRoundTripper)
	if !ok {
		t.Fatalf("expected proxy client Transport to be *policyRoundTripper, got %T", cli.Transport)
	}
	if tr, ok := prt.base.(*http.Transport); ok {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	// 1. 经代理时重定向到非 HTTPS（HTTP 降级）必须被拒绝
	if _, err := svc.fetchURL(ctx, cli, "https://www.cloudflare.com/redir-http"); !errors.Is(err, safehttp.ErrInvalidScheme) {
		t.Fatalf("expected ErrInvalidScheme on HTTP redirect via proxy, got %v", err)
	}

	// 2. 经代理时重定向到非允许主机必须被拒绝
	if _, err := svc.fetchURL(ctx, cli, "https://www.cloudflare.com/redir-evil"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected host not allowed error on evil redirect via proxy, got %v", err)
	}

	// 3. 经代理时重定向超过上限（> 3 次）必须被拒绝
	if _, err := svc.fetchURL(ctx, cli, "https://www.cloudflare.com/redir-loop"); !errors.Is(err, safehttp.ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects via proxy, got %v", err)
	}

	// 4. 初始请求非 HTTPS 或非允许主机必须被拒绝
	if _, err := svc.fetchURL(ctx, cli, "http://www.cloudflare.com/ok"); !errors.Is(err, safehttp.ErrInvalidScheme) {
		t.Fatalf("expected ErrInvalidScheme for initial HTTP URL via proxy, got %v", err)
	}
	if _, err := svc.fetchURL(ctx, cli, "https://evil.example.com/ok"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected host not allowed for initial evil host via proxy, got %v", err)
	}

	// 5. 经代理时重定向到允许的官方 HTTPS 主机（www.cloudflare.com -> api.cloudflare.com）应成功
	body, err := svc.fetchURL(ctx, cli, "https://www.cloudflare.com/redir-allowed")
	if err != nil {
		t.Fatalf("expected redirect to allowed host api.cloudflare.com to succeed via proxy, got %v", err)
	}
	if string(body) != validBody {
		t.Fatalf("unexpected body after allowed redirect: %q", string(body))
	}

	// 6. 经代理时响应体超过上限必须被拒绝
	if _, err := svc.fetchURL(ctx, cli, "https://www.cloudflare.com/oversize"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversize body rejection via proxy, got %v", err)
	}

	// 7. 经代理时超时必须生效
	if _, err := svc.fetchURL(ctx, cli, "https://www.cloudflare.com/slow"); err == nil {
		t.Fatal("expected timeout error on slow upstream via proxy")
	}

	// 8. 清除代理后，直连路径也具备完全一致的 HTTPS、主机白名单与重定向策略
	if err := st.SetSetting(ctx, releasesync.SettingReleaseProxy, ""); err != nil {
		t.Fatalf("clear agent_release_proxy: %v", err)
	}
	directCli, directCleanup, err := svc.buildHTTPClient(ctx)
	if err != nil {
		t.Fatalf("buildHTTPClient (direct): %v", err)
	}
	defer directCleanup()

	if _, ok := directCli.Transport.(*policyRoundTripper); !ok {
		t.Fatalf("expected direct client Transport to be *policyRoundTripper, got %T", directCli.Transport)
	}
	if directCli.Timeout != svc.httpTimeout {
		t.Fatalf("expected direct client Timeout=%v, got %v", svc.httpTimeout, directCli.Timeout)
	}
	if _, err := svc.fetchURL(ctx, directCli, "http://www.cloudflare.com/ok"); !errors.Is(err, safehttp.ErrInvalidScheme) {
		t.Fatalf("expected ErrInvalidScheme for initial HTTP URL on direct path, got %v", err)
	}
	if _, err := svc.fetchURL(ctx, directCli, "https://evil.example.com/ok"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected host not allowed on direct path, got %v", err)
	}
	// 直接验证直连 CheckRedirect 拒绝非 HTTPS、非允许主机与超次数重定向
	mkReq := func(raw string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, raw, nil)
		return r
	}
	if err := directCli.CheckRedirect(mkReq("http://www.cloudflare.com/ok"), []*http.Request{mkReq("https://www.cloudflare.com/ips-v4")}); !errors.Is(err, safehttp.ErrInvalidScheme) {
		t.Fatalf("expected direct CheckRedirect to reject HTTP, got %v", err)
	}
	if err := directCli.CheckRedirect(mkReq("https://evil.example.com/ok"), []*http.Request{mkReq("https://www.cloudflare.com/ips-v4")}); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected direct CheckRedirect to reject disallowed host, got %v", err)
	}
	if err := directCli.CheckRedirect(mkReq("https://api.cloudflare.com/ok"), []*http.Request{mkReq("https://www.cloudflare.com/1"), mkReq("https://www.cloudflare.com/2"), mkReq("https://www.cloudflare.com/3")}); !errors.Is(err, safehttp.ErrTooManyRedirects) {
		t.Fatalf("expected direct CheckRedirect to reject >3 redirects, got %v", err)
	}
	if err := directCli.CheckRedirect(mkReq("https://api.cloudflare.com/ok"), []*http.Request{mkReq("https://www.cloudflare.com/ips-v4")}); err != nil {
		t.Fatalf("expected direct CheckRedirect to allow https://api.cloudflare.com, got %v", err)
	}
}
