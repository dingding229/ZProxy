package xout

import (
	"testing"

	"zproxy/internal/wire"
)

// TestAddNodeWebSocketSucceeds 验证 transport.type="ws" 的链式节点出站能正确通过 Xray 初始化。
func TestAddNodeWebSocketSucceeds(t *testing.T) {
	pool, err := NewPool()
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	_, err = pool.AddNode("chain-ws", wire.NodeOutboundSettings{
		Protocol: wire.ProtoVLESS,
		Server:   "127.0.0.1",
		Port:     443,
		UUID:     "11111111-1111-1111-1111-111111111111",
		Transport: wire.TransportSettings{
			Type: "ws",
			Path: "/ws",
			Host: "cdn.example.com",
		},
		Security: wire.ClientSecurity{
			Type:       "tls",
			ServerName: "cdn.example.com",
		},
	})
	if err != nil {
		t.Fatalf("AddNode(ws) failed: %v", err)
	}
}
