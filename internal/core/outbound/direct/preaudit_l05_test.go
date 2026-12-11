package direct

import (
	"net/netip"
	"testing"
)

// TestL05_IsPrivateIPBlocksNAT64 验证 NAT64 熟知前缀 (64:ff9b::/96) 与本地前缀 (64:ff9b:1::/48) 被 IsPrivateIP 拦截。
func TestL05_IsPrivateIPBlocksNAT64(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"64:ff9b::127.0.0.1", true},
		{"64:ff9b::169.254.169.254", true},
		{"64:ff9b:1::10.0.0.1", true},
		{"64:ff9b:1:abcd::1", true},
		{"2001:4860:4860::8888", false},
	}
	for _, tc := range cases {
		got := IsPrivateIP(netip.MustParseAddr(tc.ip))
		if got != tc.want {
			t.Errorf("IsPrivateIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}
