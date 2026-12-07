package server

import (
	"encoding/json"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestVLESSEncKeypairAndValidation(t *testing.T) {
	for _, mode := range []string{"x25519", "mlkem768"} {
		dec, enc, err := generateVLESSEncKeypair(mode)
		if err != nil {
			t.Fatalf("generateVLESSEncKeypair(%s): %v", mode, err)
		}
		if !strings.HasPrefix(dec, "mlkem768x25519plus.native.600s.") {
			t.Fatalf("unexpected decryption prefix: %s", dec)
		}
		if !strings.HasPrefix(enc, "mlkem768x25519plus.native.0rtt.") {
			t.Fatalf("unexpected encryption prefix: %s", enc)
		}
		derived, err := DeriveVLESSEncryption(dec)
		if err != nil {
			t.Fatalf("DeriveVLESSEncryption(%s): %v", mode, err)
		}
		if derived != enc {
			t.Fatalf("derived encryption mismatch for %s:\ngot:  %s\nwant: %s", mode, derived, enc)
		}

		// Valid: tcp + security=none + ENC
		rawTCP, _ := json.Marshal(wire.VLESSSettings{
			Decryption: dec,
			UDP:        true,
			Transport:  wire.TransportSettings{Type: "tcp"},
			Security:   wire.SecuritySettings{Type: "none"},
		})
		_, _, _, code, msg := validateInbound("enc-tcp", wire.ProtoVLESS, "::", 443, rawTCP, nil)
		if code != "" {
			t.Fatalf("expected valid ENC tcp (%s), got %s: %s", mode, code, msg)
		}

		// Valid: xhttp + security=none + ENC
		rawXHTTP, _ := json.Marshal(wire.VLESSSettings{
			Decryption: dec,
			Transport:  wire.TransportSettings{Type: "xhttp", Path: "/enc", Mode: "auto"},
			Security:   wire.SecuritySettings{Type: "none"},
		})
		_, _, _, code, msg = validateInbound("enc-xh", wire.ProtoVLESS, "127.0.0.1", 8443, rawXHTTP, nil)
		if code != "" {
			t.Fatalf("expected valid ENC xhttp (%s), got %s: %s", mode, code, msg)
		}

		// Invalid: ENC with security=tls
		certPEM, keyPEM := genTestCertPEM(t)
		rawBadSec, _ := json.Marshal(wire.VLESSSettings{
			Decryption: dec,
			Transport:  wire.TransportSettings{Type: "tcp"},
			Security:   wire.SecuritySettings{Type: "tls", CertPEM: certPEM, KeyPEM: keyPEM},
		})
		_, _, _, code, _ = validateInbound("enc-tls", wire.ProtoVLESS, "::", 443, rawBadSec, nil)
		if code != "bad_request" {
			t.Fatalf("expected bad_request for ENC + tls, got %q", code)
		}

		// Invalid: ENC with ws transport
		rawBadTr, _ := json.Marshal(wire.VLESSSettings{
			Decryption: dec,
			Transport:  wire.TransportSettings{Type: "ws", Path: "/"},
			Security:   wire.SecuritySettings{Type: "none"},
		})
		_, _, _, code, _ = validateInbound("enc-ws", wire.ProtoVLESS, "::", 443, rawBadTr, nil)
		if code != "bad_request" {
			t.Fatalf("expected bad_request for ENC + ws, got %q", code)
		}

		// Redaction: list hides both decryption and vless_encryption; detail includes both
		inb := store.Inbound{Protocol: wire.ProtoVLESS, Listen: "127.0.0.1", SettingsJSON: string(rawXHTTP)}
		listDTO := toInboundDTO(inb, false)
		detailDTO := toInboundDTO(inb, true)
		if listDTO.VLESSEncryption != "" {
			t.Fatalf("list DTO must not include vless_encryption")
		}
		var listVS, detailVS wire.VLESSSettings
		_ = json.Unmarshal(listDTO.Settings, &listVS)
		_ = json.Unmarshal(detailDTO.Settings, &detailVS)
		if listVS.Decryption != "" {
			t.Fatalf("list DTO must redact decryption, got %q", listVS.Decryption)
		}
		if detailVS.Decryption != dec || detailDTO.VLESSEncryption != enc {
			t.Fatalf("detail DTO missing decryption/vless_encryption")
		}
		if len(detailDTO.Warnings) != 0 {
			t.Fatalf("loopback plaintext xhttp should not emit warning, got %v", detailDTO.Warnings)
		}

		// Non-loopback plaintext XHTTP emits warning (without failing validation)
		nonLoop := store.Inbound{Protocol: wire.ProtoVLESS, Listen: "::", SettingsJSON: string(rawXHTTP)}
		warnDTO := toInboundDTO(nonLoop, true)
		if len(warnDTO.Warnings) == 0 {
			t.Fatalf("expected warning for non-loopback plaintext xhttp")
		}
	}
}
