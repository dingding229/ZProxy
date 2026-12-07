package configbuild

import (
	"encoding/json"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestBuildXHTTPSplitProxyProtocolAutoPatch(t *testing.T) {
	realityLegacyJSON, _ := json.Marshal(wire.VLESSSettings{
		Decryption: "none",
		UDP:        true,
		Transport:  wire.TransportSettings{Type: "tcp"},
		Security:   wire.SecuritySettings{Type: "reality"},
		Fallbacks:  []wire.FallbackRule{{Dest: "127.0.0.1:18321", Xver: 0}}, // legacy X2b xver=0
	})
	xhttpSplitJSON, _ := json.Marshal(wire.VLESSSettings{
		Decryption: "none",
		UDP:        true,
		Transport: wire.TransportSettings{
			Type:  "xhttp",
			Path:  "/xh-split",
			Mode:  "packet-up",
			Extra: json.RawMessage(`{"xPaddingBytes":"100-500"}`),
		},
		Security: wire.SecuritySettings{Type: "none"},
	})
	xhttpPlainJSON, _ := json.Marshal(wire.VLESSSettings{
		Decryption: "none",
		UDP:        true,
		Transport:  wire.TransportSettings{Type: "xhttp", Path: "/xh-other", Mode: "auto"},
		Security:   wire.SecuritySettings{Type: "none"},
	})

	cfg := Build(Input{
		Revision: 5,
		Inbounds: []store.Inbound{
			{ID: 1, Tag: "reality-dl", Protocol: wire.ProtoVLESS, Listen: "::", Port: 443, SettingsJSON: string(realityLegacyJSON), AllUsers: true, Enabled: true},
			{ID: 2, Tag: "xhttp-split", Protocol: wire.ProtoVLESS, Listen: "127.0.0.1", Port: 18321, SettingsJSON: string(xhttpSplitJSON), AllUsers: true, Enabled: true},
			{ID: 3, Tag: "xhttp-other", Protocol: wire.ProtoVLESS, Listen: "::", Port: 18322, SettingsJSON: string(xhttpPlainJSON), AllUsers: true, Enabled: true},
		},
		XHTTPSplits: map[int64]store.XHTTPSplit{
			2: {InboundID: 2, DownloadInboundID: 1, CDNHost: "cdn.example.com", CDNPort: 443},
		},
	})

	if len(cfg.Inbounds) != 3 {
		t.Fatalf("expected 3 inbounds, got %d", len(cfg.Inbounds))
	}

	var rVS wire.VLESSSettings
	if err := json.Unmarshal(cfg.Inbounds[0].Settings, &rVS); err != nil {
		t.Fatalf("unmarshal reality: %v", err)
	}
	if len(rVS.Fallbacks) != 1 || rVS.Fallbacks[0].Xver != 2 {
		t.Fatalf("expected legacy split fallback upgraded to xver=2, got %+v", rVS.Fallbacks)
	}

	var sVS wire.VLESSSettings
	if err := json.Unmarshal(cfg.Inbounds[1].Settings, &sVS); err != nil {
		t.Fatalf("unmarshal xhttp-split: %v", err)
	}
	var extra map[string]any
	if err := json.Unmarshal(sVS.Transport.Extra, &extra); err != nil {
		t.Fatalf("unmarshal xhttp-split extra: %v", err)
	}
	if extra["acceptProxyProtocol"] != true || extra["xPaddingBytes"] != "100-500" {
		t.Fatalf("expected acceptProxyProtocol=true and preserved xPaddingBytes, got %+v", extra)
	}

	var oVS wire.VLESSSettings
	if err := json.Unmarshal(cfg.Inbounds[2].Settings, &oVS); err != nil {
		t.Fatalf("unmarshal xhttp-other: %v", err)
	}
	if len(oVS.Transport.Extra) != 0 {
		t.Fatalf("unrelated xhttp inbound should not get acceptProxyProtocol, got %s", string(oVS.Transport.Extra))
	}
}
