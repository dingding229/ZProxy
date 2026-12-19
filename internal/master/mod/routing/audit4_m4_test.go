package routing_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	. "zproxy/internal/master/routing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestAudit4_M4_HandleKeyMismatchResetsWarpAccounts 验证 M4：
// secret.key 变更后，HandleKeyMismatch 会将无法解密的 warp_accounts 重置为 failed 并清空密文。
func TestAudit4_M4_HandleKeyMismatchResetsWarpAccounts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "m4.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	cm := NewCryptoManager(st, dir, nil)
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "1.2.3.4", TokenHash: "tok-hash-m4"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	ob, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "auto-warp",
		Type:         wire.OutboundTypeWireGuard,
		SettingsJSON: `{}`,
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}
	encSettings, err := cm.EncryptOutboundSettings(wire.OutboundTypeWireGuard, []byte(`{"endpoint":"162.159.192.1:2408","secret_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peer_public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","local_address":["172.16.0.2/32"]}`))
	if err != nil {
		t.Fatalf("encrypt settings: %v", err)
	}
	tokEnc, err := cm.EncryptString("warp-token-secret")
	if err != nil {
		t.Fatalf("encrypt token: %v", err)
	}
	if err := st.UpsertWarpAccount(ctx, store.WarpAccount{
		OutboundID:  ob.ID,
		NodeID:      node.ID,
		Status:      store.WarpStatusReady,
		DeviceID:    "dev-1",
		TokenEnc:    tokEnc,
		SettingsEnc: encSettings,
	}); err != nil {
		t.Fatalf("upsert warp: %v", err)
	}

	// 删除 secret.key 模拟跨机恢复或密钥重置
	if err := os.Remove(filepath.Join(dir, "secret.key")); err != nil {
		t.Fatalf("remove secret.key: %v", err)
	}

	if err := cm.HandleKeyMismatch(ctx); err != nil {
		t.Fatalf("HandleKeyMismatch: %v", err)
	}

	got, err := st.GetWarpAccount(ctx, ob.ID, node.ID)
	if err != nil {
		t.Fatalf("get warp account: %v", err)
	}
	if got.Status != store.WarpStatusFailed {
		t.Fatalf("warp status = %q, want %q", got.Status, store.WarpStatusFailed)
	}
	if got.SettingsEnc != "" || got.TokenEnc != "" {
		t.Fatalf("expected encrypted fields cleared, got settings=%q token=%q", got.SettingsEnc, got.TokenEnc)
	}
}
