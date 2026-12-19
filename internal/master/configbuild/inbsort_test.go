package configbuild

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestReorderInboundsDoesNotChangeAgentConfig 验证 INBSORT：
// 调整入站显示顺序（inbounds.sort）不递增 revision，且 BuildForNode 生成的 wire.ConfigApply
// JSON 字节序列完全一致，Agent 不会将其判定为配置变化或重启监听。
func TestReorderInboundsDoesNotChangeAgentConfig(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cfg_inbsort.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo SG", Address: "198.51.100.20", TokenHash: "tok-demo-sg"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	inb1, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "demo-vless-1",
		Name:         "Demo VLESS 1",
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         16001,
		SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"none"}}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inb1: %v", err)
	}
	inb2, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "demo-socks-2",
		Name:         "Demo Socks 2",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         16002,
		SettingsJSON: `{"udp":true}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inb2: %v", err)
	}

	beforeCfg, err := BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode before: %v", err)
	}
	beforeRaw, err := json.Marshal(beforeCfg)
	if err != nil {
		t.Fatalf("marshal before: %v", err)
	}

	changed, err := st.ReorderInbounds(ctx, node.ID, []int64{inb2.ID, inb1.ID})
	if err != nil || !changed {
		t.Fatalf("ReorderInbounds: changed=%v err=%v", changed, err)
	}

	afterCfg, err := BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode after: %v", err)
	}
	afterRaw, err := json.Marshal(afterCfg)
	if err != nil {
		t.Fatalf("marshal after: %v", err)
	}

	if string(beforeRaw) != string(afterRaw) {
		t.Fatalf("ConfigApply changed after inbound reorder!\nbefore: %s\nafter:  %s", beforeRaw, afterRaw)
	}
}
