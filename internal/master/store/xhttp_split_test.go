package store

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func testRealitySettingsJSON(t *testing.T, shortID string) (string, string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519: %v", err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	vs := wire.VLESSSettings{
		Decryption: "none",
		UDP:        true,
		Transport:  wire.TransportSettings{Type: "tcp"},
		Security: wire.SecuritySettings{
			Type: "reality",
			Reality: &wire.RealitySettings{
				Dest:        "www.microsoft.com:443",
				ServerNames: []string{"www.microsoft.com"},
				PrivateKey:  privB64,
				ShortIDs:    []string{shortID},
			},
		},
	}
	b, _ := json.Marshal(vs)
	return string(b), pubB64
}

func testXHTTPSettingsJSON(path string) string {
	vs := wire.VLESSSettings{
		Decryption: "none",
		UDP:        true,
		Transport:  wire.TransportSettings{Type: "xhttp", Path: path, Mode: "packet-up"},
		Security:   wire.SecuritySettings{Type: "none"},
	}
	b, _ := json.Marshal(vs)
	return string(b)
}

func TestXHTTPSplitLifecycleAndFallbackSync(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "split.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "node-1", Address: "203.0.113.10", TokenHash: "hash-1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	realityJSON, pubKey := testRealitySettingsJSON(t, "a1b2c3d4")
	realityInb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "reality-dl",
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         443,
		SettingsJSON: realityJSON,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create reality inbound: %v", err)
	}

	nodeBefore, _ := st.GetNode(ctx, node.ID)

	// 1. Create XHTTP inbound bound to REALITY -> auto-appends fallback & bumps revision in same tx.
	xhttpInb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "xhttp-up",
		Protocol:     wire.ProtoVLESS,
		Listen:       "127.0.0.1",
		Port:         18321,
		SettingsJSON: testXHTTPSettingsJSON("/xhttp"),
		Enabled:      true,
	}, &XHTTPSplit{
		DownloadInboundID: realityInb.ID,
		CDNHost:           "cdn.example.com",
		CDNPort:           443,
	})
	if err != nil {
		t.Fatalf("create xhttp split inbound: %v", err)
	}

	nodeAfterBind, _ := st.GetNode(ctx, node.ID)
	if nodeAfterBind.Revision <= nodeBefore.Revision {
		t.Fatalf("expected node revision to bump on bind: before=%d after=%d", nodeBefore.Revision, nodeAfterBind.Revision)
	}

	gotReality, err := st.GetInbound(ctx, realityInb.ID)
	if err != nil {
		t.Fatalf("get reality inbound: %v", err)
	}
	var vs wire.VLESSSettings
	if err := json.Unmarshal([]byte(gotReality.SettingsJSON), &vs); err != nil {
		t.Fatalf("unmarshal reality settings: %v", err)
	}
	if len(vs.Fallbacks) != 1 || vs.Fallbacks[0].ALPN != "" || vs.Fallbacks[0].Path != "" || vs.Fallbacks[0].Dest != "127.0.0.1:18321" || vs.Fallbacks[0].Xver != 2 {
		t.Fatalf("unexpected auto-added fallbacks: %+v", vs.Fallbacks)
	}

	// 2. Deleting or disabling referenced REALITY inbound must fail with ErrInboundInUse.
	if _, _, err := st.DeleteInboundWithRelays(ctx, realityInb.ID); !errors.Is(err, ErrInboundInUse) {
		t.Fatalf("expected ErrInboundInUse on delete, got %v", err)
	} else {
		var inUse *InboundInUseError
		if !errors.As(err, &inUse) || len(inUse.Refs) != 1 || inUse.Refs[0].ID != xhttpInb.ID || inUse.Refs[0].Tag != "xhttp-up" {
			t.Fatalf("unexpected InboundInUseError refs: %+v", inUse)
		}
	}

	disabledReality := gotReality
	disabledReality.Enabled = false
	if _, _, err := st.UpdateInboundWithRelaysAndSplit(ctx, disabledReality, nil); !errors.Is(err, ErrInboundInUse) {
		t.Fatalf("expected ErrInboundInUse on disable, got %v", err)
	}

	// 3. Updating REALITY port is immediately reflected in ListXHTTPSplitDetails (for M7).
	updatedReality := gotReality
	updatedReality.Port = 8443
	if _, _, err := st.UpdateInboundWithRelaysAndSplit(ctx, updatedReality, nil); err != nil {
		t.Fatalf("update reality port: %v", err)
	}
	details, err := st.ListXHTTPSplitDetails(ctx, []int64{xhttpInb.ID})
	if err != nil {
		t.Fatalf("ListXHTTPSplitDetails: %v", err)
	}
	detail := details[xhttpInb.ID]
	if detail.DownloadInbound.Port != 8443 || detail.DownloadPublicKey != pubKey || detail.DownloadNodeAddress != "203.0.113.10" {
		t.Fatalf("unexpected split detail: %+v", detail)
	}

	// 4. Updating XHTTP port & path updates the fallback rule on REALITY in the same tx.
	xhttpUpdated := xhttpInb
	xhttpUpdated.Port = 18322
	xhttpUpdated.SettingsJSON = testXHTTPSettingsJSON("/xhttp2")
	if _, _, err := st.UpdateInboundWithRelaysAndSplit(ctx, xhttpUpdated, nil); err != nil {
		t.Fatalf("update xhttp port/path: %v", err)
	}
	gotReality, _ = st.GetInbound(ctx, realityInb.ID)
	vs = wire.VLESSSettings{}
	_ = json.Unmarshal([]byte(gotReality.SettingsJSON), &vs)
	if len(vs.Fallbacks) != 1 || vs.Fallbacks[0].Path != "" || vs.Fallbacks[0].Dest != "127.0.0.1:18322" {
		t.Fatalf("expected fallback to update to 18322, got %+v", vs.Fallbacks)
	}

	// 5. Explicit unbind removes the auto-added fallback rule & bumps revision.
	nodeBeforeUnbind, _ := st.GetNode(ctx, node.ID)
	if _, _, err := st.UpdateInboundWithRelaysAndSplit(ctx, xhttpUpdated, &XHTTPSplitUpdate{Set: true, Split: nil}); err != nil {
		t.Fatalf("unbind xhttp split: %v", err)
	}
	nodeAfterUnbind, _ := st.GetNode(ctx, node.ID)
	if nodeAfterUnbind.Revision <= nodeBeforeUnbind.Revision {
		t.Fatalf("expected revision bump on unbind")
	}
	gotReality, _ = st.GetInbound(ctx, realityInb.ID)
	vs = wire.VLESSSettings{}
	_ = json.Unmarshal([]byte(gotReality.SettingsJSON), &vs)
	if len(vs.Fallbacks) != 0 {
		t.Fatalf("expected fallback removed on unbind, got %+v", vs.Fallbacks)
	}

	// 6. Re-bind, then delete XHTTP inbound -> also cleans up fallback rule & allows deleting REALITY.
	if _, _, err := st.UpdateInboundWithRelaysAndSplit(ctx, xhttpUpdated, &XHTTPSplitUpdate{
		Set: true,
		Split: &XHTTPSplit{
			DownloadInboundID: realityInb.ID,
			CDNHost:           "cdn.example.com",
			CDNPort:           443,
		},
	}); err != nil {
		t.Fatalf("rebind xhttp split: %v", err)
	}
	if _, _, err := st.DeleteInboundWithRelays(ctx, xhttpInb.ID); err != nil {
		t.Fatalf("delete xhttp inbound: %v", err)
	}
	gotReality, _ = st.GetInbound(ctx, realityInb.ID)
	vs = wire.VLESSSettings{}
	_ = json.Unmarshal([]byte(gotReality.SettingsJSON), &vs)
	if len(vs.Fallbacks) != 0 {
		t.Fatalf("expected fallback removed on xhttp delete, got %+v", vs.Fallbacks)
	}
	if _, _, err := st.DeleteInboundWithRelays(ctx, realityInb.ID); err != nil {
		t.Fatalf("delete unreferenced reality inbound should succeed: %v", err)
	}
}

func TestRelayUnsupportedForLoopbackPlaintextXHTTP(t *testing.T) {
	node := Node{ID: 1, Address: "198.51.100.1"}

	for _, listen := range []string{"127.0.0.1", "::1", "[::1]", "localhost"} {
		inb := Inbound{
			Protocol:     wire.ProtoVLESS,
			Listen:       listen,
			Port:         18321,
			SettingsJSON: testXHTTPSettingsJSON("/xhttp"),
		}
		if _, _, err := RelayForwardSpec(inb, node); !errors.Is(err, ErrRelayUnsupported) {
			t.Fatalf("listen=%q: expected ErrRelayUnsupported, got %v", listen, err)
		}
	}

	// Non-loopback plaintext XHTTP or TLS XHTTP is still allowed.
	okInb := Inbound{
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         18321,
		SettingsJSON: testXHTTPSettingsJSON("/xhttp"),
	}
	if _, _, err := RelayForwardSpec(okInb, node); err != nil {
		t.Fatalf("expected non-loopback xhttp to be relayable, got %v", err)
	}
}
