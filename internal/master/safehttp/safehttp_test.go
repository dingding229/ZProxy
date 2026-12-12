package safehttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		allowLoop    bool
		wantBlocked  bool
	}{
		{"1.1.1.1", false, false, false},
		{"2606:4700:4700::1111", false, false, false},
		{"127.0.0.1", false, false, true},
		{"127.0.0.1", true, false, true},
		{"127.0.0.1", false, true, false},
		{"::1", false, false, true},
		{"::1", false, true, false},
		{"10.0.0.5", false, false, true},
		{"10.0.0.5", true, false, false},
		{"192.168.1.10", false, false, true},
		{"192.168.1.10", true, false, false},
		// 云元数据与链路本地在任何模式下都必须拒绝
		{"169.254.169.254", false, false, true},
		{"169.254.169.254", true, true, true},
		{"100.100.100.200", true, true, true},
		{"fd00:ec2::254", true, true, true},
		{"fe80::1", true, true, true},
		// IPv6 过渡前缀内嵌元数据/私网
		{"64:ff9b::169.254.169.254", true, true, true},
		{"64:ff9b::10.0.0.1", false, false, true},
		{"2002:a9fe:a9fe::1", true, true, true},
		{"::ffff:169.254.169.254", true, true, true},
		{"::169.254.169.254", true, true, true},
	}
	for _, tc := range cases {
		ip := netip.MustParseAddr(tc.ip)
		got := IsBlockedIP(ip, tc.allowPrivate, tc.allowLoop)
		if got != tc.wantBlocked {
			t.Errorf("IsBlockedIP(%s, private=%v, loop=%v) = %v, want %v",
				tc.ip, tc.allowPrivate, tc.allowLoop, got, tc.wantBlocked)
		}
	}
}

func TestNewClientBlocksLoopbackAndRedirects(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// 默认禁止回环，应拦截 127.0.0.1
	cli := NewClient(Options{})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	if _, err := cli.Do(req); err == nil {
		t.Fatalf("expected default safehttp client to block loopback httptest server")
	}

	// 允许回环时正常放行
	cliLoop := NewClient(Options{AllowLoopback: true})
	resp, err := cliLoop.Do(req)
	if err != nil {
		t.Fatalf("expected allow-loopback client to succeed, got %v", err)
	}
	resp.Body.Close()

	// RedactURL 剥离 userinfo 与 query
	if got := RedactURL("https://user:secret@example.com/path?token=123#frag"); got != "https://example.com/path" {
		t.Fatalf("RedactURL = %q, want https://example.com/path", got)
	}
}

func TestBH01_IPv6ZoneBypass(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		allowLoop    bool
		wantBlocked  bool
	}{
		{"64:ff9b::169.254.169.254%eth0", false, false, true},
		{"64:ff9b::169.254.169.254%eth0", true, true, true},
		{"64:ff9b::10.0.0.1%eth0", false, false, true},
		{"fd00:ec2::254%eth0", true, false, true},
		{"fd00:ec2::254%eth0", true, true, true},
		{"2002:7f00:0001::1%eth0", false, false, true},
		{"::169.254.169.254%eth0", true, true, true},
		{"fe80::1%eth0", true, true, true},
		// 公网 IPv6 带 Zone ID 剥离后仍放行
		{"2606:4700:4700::1111%eth0", false, false, false},
	}
	for _, tc := range cases {
		ip := netip.MustParseAddr(tc.ip)
		if got := IsBlockedIP(ip, tc.allowPrivate, tc.allowLoop); got != tc.wantBlocked {
			t.Errorf("IsBlockedIP(%s, private=%v, loop=%v) = %v, want %v",
				tc.ip, tc.allowPrivate, tc.allowLoop, got, tc.wantBlocked)
		}
	}

	dial := SafeDialContext(true, true)
	if _, err := dial(context.Background(), "tcp", "[fd00:ec2::254%eth0]:80"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected SafeDialContext to reject zoned AWS IMDS with ErrBlockedAddress, got %v", err)
	}
	dialStrict := SafeDialContext(false, false)
	if _, err := dialStrict(context.Background(), "tcp", "[64:ff9b::169.254.169.254%eth0]:80"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected SafeDialContext to reject zoned NAT64 metadata with ErrBlockedAddress, got %v", err)
	}
}
