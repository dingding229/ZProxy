package server

import (
	"testing"

	"zproxy/internal/wire"
)

func TestValidateVLESSFallbacks(t *testing.T) {
	base := func() wire.VLESSSettings {
		return wire.VLESSSettings{
			Decryption: "none",
			Transport:  wire.TransportSettings{Type: "tcp"},
			Security:   wire.SecuritySettings{Type: "reality"},
		}
	}

	// Valid loopback IPv4 & IPv6 with xver 0/1/2
	vs := base()
	vs.Fallbacks = []wire.FallbackRule{
		{ALPN: "h2", Path: "/xhttp", Dest: "127.0.0.1:18321", Xver: 2},
		{Name: "example.com", ALPN: "http/1.1", Path: "/sub", Dest: "[::1]:18322", Xver: 1},
		{Dest: "127.0.0.1:18323", Xver: 0},
	}
	if code, msg := validateVLESSFallbacks(&vs); code != "" {
		t.Fatalf("expected valid fallbacks, got %s: %s", code, msg)
	}

	// Reject invalid xver
	for _, bad := range []int{-1, 3} {
		vs = base()
		vs.Fallbacks = []wire.FallbackRule{{Dest: "127.0.0.1:18321", Xver: bad}}
		if code, _ := validateVLESSFallbacks(&vs); code == "" {
			t.Fatalf("expected xver=%d to be rejected", bad)
		}
	}

	// Reject non-loopback dest
	vs = base()
	vs.Fallbacks = []wire.FallbackRule{{ALPN: "h2", Path: "/xhttp", Dest: "10.0.0.5:18321"}}
	if code, _ := validateVLESSFallbacks(&vs); code == "" {
		t.Fatal("expected non-loopback dest to be rejected")
	}

	// Reject invalid ALPN
	vs = base()
	vs.Fallbacks = []wire.FallbackRule{{ALPN: "h3", Path: "/xhttp", Dest: "127.0.0.1:18321"}}
	if code, _ := validateVLESSFallbacks(&vs); code == "" {
		t.Fatal("expected invalid alpn to be rejected")
	}

	// Reject path not starting with /
	vs = base()
	vs.Fallbacks = []wire.FallbackRule{{ALPN: "h2", Path: "xhttp", Dest: "127.0.0.1:18321"}}
	if code, _ := validateVLESSFallbacks(&vs); code == "" {
		t.Fatal("expected relative path to be rejected")
	}

	// Reject fallbacks with security=none or xhttp transport or decryption!=none
	vs = base()
	vs.Security.Type = "none"
	vs.Fallbacks = []wire.FallbackRule{{Dest: "127.0.0.1:18321"}}
	if code, _ := validateVLESSFallbacks(&vs); code == "" {
		t.Fatal("expected fallbacks with security=none to be rejected")
	}

	vs = base()
	vs.Transport.Type = "xhttp"
	vs.Fallbacks = []wire.FallbackRule{{Dest: "127.0.0.1:18321"}}
	if code, _ := validateVLESSFallbacks(&vs); code == "" {
		t.Fatal("expected fallbacks with xhttp transport to be rejected")
	}

	vs = base()
	vs.Decryption = "mlkem768x25519plus.native.600s.dummy"
	vs.Fallbacks = []wire.FallbackRule{{Dest: "127.0.0.1:18321"}}
	if code, _ := validateVLESSFallbacks(&vs); code == "" {
		t.Fatal("expected fallbacks with decryption!=none to be rejected")
	}
}
