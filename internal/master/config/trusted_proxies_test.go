package config

import (
	"net"
	"net/netip"
	"sync"
	"testing"
)

func TestDetectPrivateInterfaceSubnets(t *testing.T) {
	mustNet := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", cidr, err)
		}
		n.IP = ip
		return n
	}

	addrs := []net.Addr{
		mustNet("127.0.0.1/8"),       // loopback -> skip
		mustNet("::1/128"),           // loopback -> skip
		mustNet("203.0.113.5/24"),    // public -> skip
		mustNet("169.254.1.2/16"),    // link-local -> skip
		mustNet("fe80::1/64"),        // link-local -> skip
		mustNet("192.168.144.2/20"),  // docker bridge -> 192.168.144.0/20
		mustNet("192.168.144.99/20"), // duplicate subnet -> deduplicated
		mustNet("172.18.0.3/16"),     // docker network -> 172.18.0.0/16 (not whole 172.16/12)
		mustNet("10.42.0.5/24"),      // private -> 10.42.0.0/24
		mustNet("fd00:abcd::2/64"),   // ULA IPv6 -> fd00:abcd::/64
	}

	got := DetectPrivateInterfaceSubnets(addrs)
	want := []string{
		"10.42.0.0/24",
		"172.18.0.0/16",
		"192.168.144.0/20",
		"fd00:abcd::/64",
	}
	if len(got) != len(want) {
		t.Fatalf("len=%d (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Errorf("got[%d]=%s, want %s", i, got[i], w)
		}
	}
}

func TestTrustedProxiesHotReloadConcurrent(t *testing.T) {
	cfg := Default()
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	cfg.SetDetectedDockerSubnets([]netip.Prefix{netip.MustParsePrefix("192.168.144.0/20")})

	// 默认 auto=true、cloudflare=false：识别 Docker 子网，不默认信任 Cloudflare，也不识别未覆盖的 172.30.0.1
	if !cfg.IsTrustedProxy(netip.MustParseAddr("192.168.144.1")) {
		t.Fatal("expected detected docker gateway trusted in auto mode")
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("104.16.132.229")) {
		t.Fatal("expected cloudflare ipv4 NOT trusted by default (SEC-01)")
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("2400:cb00::1234")) {
		t.Fatal("expected cloudflare ipv6 NOT trusted by default (SEC-01)")
	}
	// 显式开启 Cloudflare 开关后应信任 Cloudflare 网段
	if err := cfg.UpdateTrustedProxiesConfig(nil, true, true); err != nil {
		t.Fatalf("enable cloudflare: %v", err)
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("104.16.132.229")) {
		t.Fatal("expected cloudflare ipv4 trusted when cloudflare switch enabled")
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("2400:cb00::1234")) {
		t.Fatal("expected cloudflare ipv6 trusted when cloudflare switch enabled")
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("172.30.0.1")) {
		t.Fatal("expected unrelated 172.30.0.1 not trusted")
	}

	// 并发读写热更新（-race 检查）
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = cfg.IsTrustedProxy(netip.MustParseAddr("192.168.144.1"))
				_ = cfg.IsTrustedProxy(netip.MustParseAddr("104.16.132.229"))
				_ = cfg.IsTrustedProxy(netip.MustParseAddr("10.99.0.1"))
				_ = cfg.DetectedTrustedProxies()
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				auto := (j+id)%2 == 0
				if err := cfg.UpdateTrustedProxies([]string{"10.99.0.0/24"}, auto); err != nil {
					t.Errorf("UpdateTrustedProxies: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()

	// 关闭 auto 与 cloudflare 后，不再信任 Docker / CF，仅保留手填与回环
	if err := cfg.UpdateTrustedProxiesConfig([]string{"10.99.0.0/24"}, false, false); err != nil {
		t.Fatalf("disable auto: %v", err)
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("192.168.144.1")) {
		t.Fatal("expected docker gateway untrusted when auto=false")
	}
	if cfg.IsTrustedProxy(netip.MustParseAddr("104.16.132.229")) {
		t.Fatal("expected cloudflare untrusted when auto=false")
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("10.99.0.5")) {
		t.Fatal("expected manual CIDR trusted")
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("expected loopback always trusted")
	}
}

func TestTrustedProxiesAutoEnvOverride(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"false", false},
		{"0", false},
		{"FALSE", false},
		{"true", true},
		{"1", true},
		{"", true},
	} {
		t.Setenv("ZPROXY_TRUSTED_PROXIES_AUTO", tc.val)
		cfg, err := Load(t.TempDir() + "/nonexistent.yaml")
		if err != nil {
			t.Fatalf("Load(%q): %v", tc.val, err)
		}
		if cfg.TrustedProxiesAuto != tc.want {
			t.Errorf("ZPROXY_TRUSTED_PROXIES_AUTO=%q: got %v, want %v", tc.val, cfg.TrustedProxiesAuto, tc.want)
		}
	}
}
