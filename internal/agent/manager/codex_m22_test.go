package manager

import (
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"zproxy/internal/wire"
)

// TestM22_ListeningPortsIncludesSocks5UDPRelayPool 验证 M22：
// 开启 UDP 的 SOCKS5 入站在 ListeningPorts() 中自动纳入受控 UDP 中继端口池，供 PortGuard 放行。
func TestM22_ListeningPortsIncludesSocks5UDPRelayPool(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()

	rawCfg, _ := json.Marshal(map[string]any{
		"udp":                  true,
		"udp_relay_port_start": 42000,
		"udp_relay_port_end":   42005,
	})
	m.mu.Lock()
	m.inbounds["s5-udp"] = &managedInbound{
		spec: wire.InboundSpec{
			Tag:      "s5-udp",
			Protocol: wire.ProtoSocks5,
			Port:     1080,
			Settings: rawCfg,
		},
	}
	m.mu.Unlock()

	_, udpPorts := m.collectAllListeningPorts()
	m.mu.Lock()
	delete(m.inbounds, "s5-udp")
	m.mu.Unlock()
	got := make(map[int]bool, len(udpPorts))
	for _, p := range udpPorts {
		got[p] = true
	}
	for p := 42000; p <= 42005; p++ {
		if !got[p] {
			t.Fatalf("expected SOCKS5 UDP relay port %d in ListeningPorts() for PortGuard (M22), got=%v", p, udpPorts)
		}
	}
}
