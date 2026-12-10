package server

import (
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestSanitizeAccessSource(t *testing.T) {
	node := store.Node{
		ID:           1,
		Name:         "JP-1",
		Address:      "203.0.113.10",
		ReportedIPv4: "198.51.100.20",
		ReportedIPv6: "2a12:a303:102::10a0",
	}

	cases := []struct {
		name   string
		source string
		proto  string
		want   string
	}{
		{
			name:   "snell with node reported IPv6 and port -> cleared",
			source: "[2a12:a303:102::10a0]:54321",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with node reported IPv6 bare -> cleared",
			source: "2a12:a303:102:0:0:0:0:10a0",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with node Address IPv4 -> cleared",
			source: "203.0.113.10:40123",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with node ReportedIPv4 -> cleared",
			source: "198.51.100.20:40123",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with loopback IPv4 -> cleared",
			source: "127.0.0.1:50000",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with loopback IPv6 -> cleared",
			source: "[::1]:50000",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with private IPv4 -> cleared",
			source: "10.0.0.5:50000",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with private IPv6 ULA -> cleared",
			source: "[fd00::1]:50000",
			proto:  wire.ProtoSnell,
			want:   "",
		},
		{
			name:   "snell with unrelated public client IP -> preserved",
			source: "192.0.2.99:51234",
			proto:  wire.ProtoSnell,
			want:   "192.0.2.99:51234",
		},
		{
			name:   "non-snell (vless) with node IPv6 -> preserved",
			source: "[2a12:a303:102::10a0]:54321",
			proto:  wire.ProtoVLESS,
			want:   "[2a12:a303:102::10a0]:54321",
		},
		{
			name:   "non-snell (trojan) with private IP -> preserved",
			source: "192.168.1.10:54321",
			proto:  wire.ProtoTrojan,
			want:   "192.168.1.10:54321",
		},
		{
			name:   "empty source stays empty",
			source: "",
			proto:  wire.ProtoSnell,
			want:   "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeAccessSource(tc.source, tc.proto, node)
			if got != tc.want {
				t.Errorf("sanitizeAccessSource(%q, %q) = %q, want %q", tc.source, tc.proto, got, tc.want)
			}
		})
	}
}
