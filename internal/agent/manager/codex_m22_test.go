package manager

import (
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"zproxy/internal/wire"
)

// TestM22_ListeningPortsIncludesSocks5SingleUDPPort 验证 M22 / C-05：
// 1. 开启 UDP 的 SOCKS5 入站仅放行单个 UDP 中继端口（默认同 TCP 端口，或可选 udp_port），供 PortGuard 放行；
// 2. 两个 SOCKS5 UDP 入站默认各自复用自己的 TCP 端口，互不冲突；
// 3. 未开启 UDP 的 SOCKS5 入站不放行 UDP 端口；
// 4. 自定义 udp_port 与其他入站冲突时报错。
func TestM22_ListeningPortsIncludesSocks5SingleUDPPort(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()

	rawDefaultUDP, _ := json.Marshal(map[string]any{"udp": true})
	rawCustomUDP, _ := json.Marshal(map[string]any{"udp": true, "udp_port": 42000})
	m.mu.Lock()
	m.inbounds["s5-a"] = &managedInbound{
		spec: wire.InboundSpec{Tag: "s5-a", Protocol: wire.ProtoSocks5, Port: 1080, Settings: rawDefaultUDP},
	}
	m.inbounds["s5-b"] = &managedInbound{
		spec: wire.InboundSpec{Tag: "s5-b", Protocol: wire.ProtoSocks5, Port: 1081, Settings: rawCustomUDP},
	}
	m.mu.Unlock()

	_, udpPorts := m.collectAllListeningPorts()
	m.mu.Lock()
	delete(m.inbounds, "s5-a")
	delete(m.inbounds, "s5-b")
	m.mu.Unlock()
	if len(udpPorts) != 2 {
		t.Fatalf("expected exactly 2 UDP ports (1080 and 42000) for PortGuard (C-05), got %v", udpPorts)
	}
	got := map[int]bool{}
	for _, p := range udpPorts {
		got[p] = true
	}
	if !got[1080] || !got[42000] {
		t.Fatalf("expected UDP ports {1080, 42000}, got %v", udpPorts)
	}

	// 两个默认 SOCKS5 UDP 入站各自复用自己的 TCP 端口，不冲突
	if err := validateSocks5UDPPortConflicts(
		wire.InboundSpec{Tag: "s5-a", Protocol: wire.ProtoSocks5, Port: 1080, Settings: rawDefaultUDP},
		[]wire.InboundSpec{
			{Tag: "s5-a", Protocol: wire.ProtoSocks5, Port: 1080, Settings: rawDefaultUDP},
			{Tag: "s5-b", Protocol: wire.ProtoSocks5, Port: 1081, Settings: rawDefaultUDP},
		},
	); err != nil {
		t.Fatalf("two default SOCKS5 UDP inbounds on different ports should not conflict: %v", err)
	}

	// 未启用 UDP 的 SOCKS5 入站不得放行 UDP 端口
	rawNoUDP, _ := json.Marshal(map[string]any{"udp": false})
	m.mu.Lock()
	m.inbounds["s5-tcp-only"] = &managedInbound{
		spec: wire.InboundSpec{Tag: "s5-tcp-only", Protocol: wire.ProtoSocks5, Port: 1082, Settings: rawNoUDP},
	}
	m.mu.Unlock()
	_, udpPorts2 := m.collectAllListeningPorts()
	m.mu.Lock()
	delete(m.inbounds, "s5-tcp-only")
	m.mu.Unlock()
	if len(udpPorts2) != 0 {
		t.Fatalf("expected 0 UDP ports when SOCKS5 UDP is disabled (C-05), got %v", udpPorts2)
	}

	// 自定义 udp_port 与同节点其他入站端口冲突时报错
	conflictErr := validateSocks5UDPPortConflicts(
		wire.InboundSpec{Tag: "s5-b", Protocol: wire.ProtoSocks5, Port: 1081, Settings: rawCustomUDP},
		[]wire.InboundSpec{
			{Tag: "s5-b", Protocol: wire.ProtoSocks5, Port: 1081, Settings: rawCustomUDP},
			{Tag: "hy2-other", Protocol: wire.ProtoHysteria2, Port: 42000},
		},
	)
	if conflictErr == nil {
		t.Fatalf("expected port conflict error when SOCKS5 custom udp_port overlaps another inbound port (C-05)")
	}

	// ADV-01: 可选歧义回退临时端口范围同样由 PortGuard 放行，且与同节点其他入站冲突时报错
	rawWithFB, _ := json.Marshal(map[string]any{
		"udp":                     true,
		"udp_fallback_port_start": 43000,
		"udp_fallback_port_end":   43003,
	})
	m.mu.Lock()
	m.inbounds["s5-fb"] = &managedInbound{
		spec: wire.InboundSpec{Tag: "s5-fb", Protocol: wire.ProtoSocks5, Port: 1085, Settings: rawWithFB},
	}
	m.mu.Unlock()
	_, udpPortsFB := m.collectAllListeningPorts()
	m.mu.Lock()
	delete(m.inbounds, "s5-fb")
	m.mu.Unlock()
	gotFB := map[int]bool{}
	for _, p := range udpPortsFB {
		gotFB[p] = true
	}
	for _, wantP := range []int{1085, 43000, 43001, 43002, 43003} {
		if !gotFB[wantP] {
			t.Fatalf("expected PortGuard UDP port %d for SOCKS5 primary+fallback range, got %v", wantP, udpPortsFB)
		}
	}
	if err := validateSocks5UDPPortConflicts(
		wire.InboundSpec{Tag: "s5-fb", Protocol: wire.ProtoSocks5, Port: 1085, Settings: rawWithFB},
		[]wire.InboundSpec{
			{Tag: "s5-fb", Protocol: wire.ProtoSocks5, Port: 1085, Settings: rawWithFB},
			{Tag: "hy2-overlap", Protocol: wire.ProtoHysteria2, Port: 43002},
		},
	); err == nil {
		t.Fatalf("expected port conflict error when SOCKS5 fallback range overlaps another inbound port (ADV-01)")
	}
}
