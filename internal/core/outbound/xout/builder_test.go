package xout

import (
	"encoding/base64"
	"encoding/hex"
	"testing"

	"zproxy/internal/wire"
)

func TestValidateWGKeyToHex(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	b64 := base64.StdEncoding.EncodeToString(raw)
	got, err := validateWGKeyToHex(b64)
	if err != nil {
		t.Fatalf("validateWGKeyToHex valid key: %v", err)
	}
	if got != hex.EncodeToString(raw) {
		t.Fatalf("got %q, want %q", got, hex.EncodeToString(raw))
	}

	for _, bad := range []string{"", "   ", "not-base64!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := validateWGKeyToHex(bad); err == nil {
			t.Fatalf("expected error for invalid key %q", bad)
		}
	}
}

func TestParseSSCipher(t *testing.T) {
	for _, valid := range []string{"aes-128-gcm", "AES-256-GCM", "chacha20-ietf-poly1305", "chacha20-poly1305"} {
		if _, err := parseSSCipher(valid); err != nil {
			t.Fatalf("parseSSCipher(%q) unexpected error: %v", valid, err)
		}
	}
	if _, err := parseSSCipher("rc4-md5"); err == nil {
		t.Fatalf("expected error for unsupported cipher")
	}
}

func TestBuildClientStreamConfig(t *testing.T) {
	// tcp + none
	sc, err := buildClientStreamConfig(wire.TransportSettings{}, wire.ClientSecurity{}, "example.com")
	if err != nil || sc.ProtocolName != "tcp" || sc.SecurityType != "" {
		t.Fatalf("tcp+none: sc=%+v err=%v", sc, err)
	}

	// ws + tls
	sc, err = buildClientStreamConfig(
		wire.TransportSettings{Type: "ws", Path: "/ws", Host: "cdn.example.com"},
		wire.ClientSecurity{Type: "tls", ServerName: "sni.example.com", ALPN: []string{"h2"}},
		"example.com",
	)
	if err != nil || sc.ProtocolName != "websocket" || len(sc.TransportSettings) != 1 || sc.SecurityType == "" {
		t.Fatalf("ws+tls: sc=%+v err=%v", sc, err)
	}

	// grpc + reality
	pub := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	sc, err = buildClientStreamConfig(
		wire.TransportSettings{Type: "grpc", ServiceName: "svc"},
		wire.ClientSecurity{Type: "reality", ServerName: "www.example.com", PublicKey: pub, ShortID: "01020304"},
		"example.com",
	)
	if err != nil || sc.ProtocolName != "grpc" || len(sc.TransportSettings) != 1 || sc.SecurityType == "" {
		t.Fatalf("grpc+reality: sc=%+v err=%v", sc, err)
	}

	// invalid transport / security
	if _, err := buildClientStreamConfig(wire.TransportSettings{Type: "kcp"}, wire.ClientSecurity{}, "example.com"); err == nil {
		t.Fatalf("expected error for unsupported transport")
	}
	if _, err := buildClientStreamConfig(wire.TransportSettings{}, wire.ClientSecurity{Type: "xtls"}, "example.com"); err == nil {
		t.Fatalf("expected error for unsupported security")
	}
}
