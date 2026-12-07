package server

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func genTestCertPEM(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func genTestRealityKey(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes())
}

func TestValidateXrayInboundMatrix(t *testing.T) {
	certPEM, keyPEM := genTestCertPEM(t)
	privKey := genTestRealityKey(t)

	tlsSec := wire.SecuritySettings{Type: "tls", CertPEM: certPEM, KeyPEM: keyPEM}
	realitySec := wire.SecuritySettings{
		Type: "reality",
		Reality: &wire.RealitySettings{
			Dest:        "www.microsoft.com:443",
			ServerNames: []string{"www.microsoft.com"},
			PrivateKey:  privKey,
			ShortIDs:    []string{"01020304"},
		},
	}
	noneSec := wire.SecuritySettings{Type: "none"}

	cases := []struct {
		name     string
		proto    string
		settings any
		wantCode string
	}{
		// Valid VLESS
		{"vless-tcp-reality", wire.ProtoVLESS, wire.VLESSSettings{Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec}, ""},
		{"vless-tcp-reality-vision", wire.ProtoVLESS, wire.VLESSSettings{Flow: "xtls-rprx-vision", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec}, ""},
		{"vless-tcp-tls-vision", wire.ProtoVLESS, wire.VLESSSettings{Flow: "xtls-rprx-vision", Decryption: "none", Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec}, ""},
		{"vless-ws-tls", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "ws", Path: "/ws"}, Security: tlsSec}, ""},
		{"vless-ws-none", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "ws", Path: "/ws"}, Security: noneSec}, ""},
		{"vless-grpc-reality", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "grpc", ServiceName: "svc"}, Security: realitySec}, ""},
		// Invalid VLESS
		{"vless-vision-ws", wire.ProtoVLESS, wire.VLESSSettings{Flow: "xtls-rprx-vision", Transport: wire.TransportSettings{Type: "ws", Path: "/"}, Security: tlsSec}, "bad_request"},
		{"vless-vision-none", wire.ProtoVLESS, wire.VLESSSettings{Flow: "xtls-rprx-vision", Transport: wire.TransportSettings{Type: "tcp"}, Security: noneSec}, "bad_request"},
		{"vless-ws-reality", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "ws", Path: "/"}, Security: realitySec}, "bad_request"},
		{"vless-xhttp-reality-auto", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "auto"}, Security: realitySec}, ""},
		{"vless-xhttp-tls-packet", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "packet-up", Extra: json.RawMessage(`{"xPaddingBytes":"100-1000"}`)}, Security: tlsSec}, ""},
		{"vless-xhttp-none-stream-up", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "stream-up"}, Security: noneSec}, ""},
		{"vless-xhttp-none-stream-one", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "stream-one"}, Security: noneSec}, ""},
		{"vless-xhttp-bad-mode", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "invalid"}, Security: noneSec}, "bad_request"},
		{"vless-xhttp-extra-downloadSettings", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "auto", Extra: json.RawMessage(`{"downloadSettings":{"address":"1.2.3.4"}}`)}, Security: noneSec}, "bad_request"},
		{"vless-xhttp-extra-not-object", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "xhttp", Path: "/xh", Mode: "auto", Extra: json.RawMessage(`[1,2,3]`)}, Security: noneSec}, "bad_request"},
		{"vless-enc-invalid-format", wire.ProtoVLESS, wire.VLESSSettings{Decryption: "mlkem768x25519plus.native.0rtt.xxx", Transport: wire.TransportSettings{Type: "tcp"}, Security: noneSec}, "bad_request"},
		{"vless-grpc-empty-svc", wire.ProtoVLESS, wire.VLESSSettings{Transport: wire.TransportSettings{Type: "grpc"}, Security: realitySec}, "bad_request"},
		// Deprecated vless_reality
		{"vless-reality-deprecated", wire.ProtoVLESSReality, wire.VLESSRealitySettings{}, "protocol_deprecated"},
		// Valid & Invalid Trojan
		{"trojan-tcp-tls", wire.ProtoTrojan, wire.TrojanSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec}, ""},
		{"trojan-tcp-reality", wire.ProtoTrojan, wire.TrojanSettings{Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec}, ""},
		{"trojan-grpc-reality", wire.ProtoTrojan, wire.TrojanSettings{Transport: wire.TransportSettings{Type: "grpc", ServiceName: "tg"}, Security: realitySec}, ""},
		{"trojan-none-invalid", wire.ProtoTrojan, wire.TrojanSettings{Transport: wire.TransportSettings{Type: "tcp"}, Security: noneSec}, "bad_request"},
		{"trojan-ws-invalid", wire.ProtoTrojan, wire.TrojanSettings{Transport: wire.TransportSettings{Type: "ws", Path: "/"}, Security: tlsSec}, "bad_request"},
		// Valid & Invalid VMess
		{"vmess-tcp-none", wire.ProtoVMess, wire.VMessSettings{Transport: wire.TransportSettings{Type: "tcp"}, Security: noneSec}, ""},
		{"vmess-ws-tls", wire.ProtoVMess, wire.VMessSettings{Transport: wire.TransportSettings{Type: "ws", Path: "/vm"}, Security: tlsSec}, ""},
		{"vmess-reality-invalid", wire.ProtoVMess, wire.VMessSettings{Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec}, "bad_request"},
		{"vmess-grpc-invalid", wire.ProtoVMess, wire.VMessSettings{Transport: wire.TransportSettings{Type: "grpc", ServiceName: "g"}, Security: tlsSec}, "bad_request"},
		// Valid & Invalid Shadowsocks
		{"ss-aes128", wire.ProtoShadowsocks, wire.ShadowsocksSettings{Method: "aes-128-gcm", UDP: true}, ""},
		{"ss-aes256", wire.ProtoShadowsocks, wire.ShadowsocksSettings{Method: "aes-256-gcm", UDP: false}, ""},
		{"ss-chacha20", wire.ProtoShadowsocks, wire.ShadowsocksSettings{Method: "chacha20-ietf-poly1305", UDP: true}, ""},
		{"ss-invalid-method", wire.ProtoShadowsocks, wire.ShadowsocksSettings{Method: "rc4-md5"}, "method_not_supported"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.settings)
			_, _, _, errCode, errMsg := validateInbound("tag-1", tc.proto, "::", 443, raw, nil)
			if errCode != tc.wantCode {
				t.Fatalf("got errCode=%q (%s), want %q", errCode, errMsg, tc.wantCode)
			}
		})
	}
}

func TestXrayInboundRedactionAndEditPreserve(t *testing.T) {
	certPEM, keyPEM := genTestCertPEM(t)
	privKey := genTestRealityKey(t)

	// 1. TLS: key_pem never returned in detail or list; edit without key_pem preserves it.
	rawTLS, _ := json.Marshal(wire.TrojanSettings{
		UDP:       true,
		Transport: wire.TransportSettings{Type: "tcp"},
		Security:  wire.SecuritySettings{Type: "tls", CertPEM: certPEM, KeyPEM: keyPEM},
	})
	_, _, _, errCode, normTLS := validateInbound("tr-1", wire.ProtoTrojan, "::", 443, rawTLS, nil)
	if errCode != "" {
		t.Fatalf("validate tls: %s %s", errCode, normTLS)
	}
	inbTLS := store.Inbound{Protocol: wire.ProtoTrojan, SettingsJSON: normTLS}
	dtoDetail := toInboundDTO(inbTLS, true)
	if dtoDetail.CertInfo == nil || dtoDetail.CertInfo.SubjectCN != "test.example.com" {
		t.Fatalf("expected cert_info, got %+v", dtoDetail.CertInfo)
	}
	var decodedDetail wire.TrojanSettings
	_ = json.Unmarshal(dtoDetail.Settings, &decodedDetail)
	if decodedDetail.Security.KeyPEM != "" {
		t.Fatalf("key_pem must never be returned in detail response")
	}

	// Edit without submitting key_pem should preserve old key_pem.
	editRaw, _ := json.Marshal(wire.TrojanSettings{
		UDP:       false,
		Transport: wire.TransportSettings{Type: "tcp"},
		Security:  wire.SecuritySettings{Type: "tls", CertPEM: certPEM},
	})
	_, _, _, errCode, normEdited := validateInbound("tr-1", wire.ProtoTrojan, "::", 443, editRaw, &inbTLS)
	if errCode != "" {
		t.Fatalf("edit preserve key_pem failed: %s %s", errCode, normEdited)
	}
	var decodedEdited wire.TrojanSettings
	_ = json.Unmarshal([]byte(normEdited), &decodedEdited)
	if decodedEdited.Security.KeyPEM != strings.TrimSpace(keyPEM) {
		t.Fatalf("expected preserved key_pem after edit")
	}

	// 2. REALITY: private_key hidden in list, shown in detail; public_key derived in both.
	rawReality, _ := json.Marshal(wire.VLESSSettings{
		Flow:       "xtls-rprx-vision",
		Decryption: "none",
		Transport:  wire.TransportSettings{Type: "tcp"},
		Security: wire.SecuritySettings{
			Type: "reality",
			Reality: &wire.RealitySettings{
				Dest:        "www.microsoft.com:443",
				ServerNames: []string{"www.microsoft.com"},
				PrivateKey:  privKey,
				ShortIDs:    []string{"aabb"},
			},
		},
	})
	_, _, _, errCode, normReality := validateInbound("vl-1", wire.ProtoVLESS, "::", 443, rawReality, nil)
	if errCode != "" {
		t.Fatalf("validate reality: %s %s", errCode, normReality)
	}
	inbReality := store.Inbound{Protocol: wire.ProtoVLESS, SettingsJSON: normReality}
	dtoList := toInboundDTO(inbReality, false)
	dtoRDetail := toInboundDTO(inbReality, true)
	if dtoList.PublicKey == "" || dtoRDetail.PublicKey != dtoList.PublicKey {
		t.Fatalf("expected matching public_key in list/detail, got %q vs %q", dtoList.PublicKey, dtoRDetail.PublicKey)
	}
	var listVS, detailVS wire.VLESSSettings
	_ = json.Unmarshal(dtoList.Settings, &listVS)
	_ = json.Unmarshal(dtoRDetail.Settings, &detailVS)
	if listVS.Security.Reality.PrivateKey != "" {
		t.Fatalf("reality private_key must be redacted in list response")
	}
	if detailVS.Security.Reality.PrivateKey != privKey {
		t.Fatalf("reality private_key must be present in detail response")
	}
}
