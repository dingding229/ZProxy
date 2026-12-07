package store_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestListCertificatesByIDsAndInboundCertRef 在完整 goose 迁移后的真实 SQLite 库上
// 验证订阅相关的证书批量查询与 cert_id 入站关联，防止列名/schema 漂移。
func TestListCertificatesByIDsAndInboundCertRef(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub_certs.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "HK-1", "hk1.example.com", "hash-hk1")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name:    "alice",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	cert, err := st.CreateCertificate(ctx, store.Certificate{
		Name:              "e4-selfsigned",
		Domains:           []string{"tls.certlib.test", "*.certlib.test"},
		Source:            "selfsigned",
		CertPEM:           "-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n",
		KeyPEMEnc:         "enc-key",
		NotBefore:         1700000000,
		NotAfter:          1800000000,
		Issuer:            "CN=tls.certlib.test",
		FingerprintSHA256: "AA:BB:CC:DD",
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	settingsJSON := fmt.Sprintf(`{"udp":true,"transport":{"type":"tcp"},"security":{"type":"tls","cert_id":%d}}`, cert.ID)
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "vless-certlib",
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         8443,
		SettingsJSON: settingsJSON,
		AllUsers:     true,
		Enabled:      true,
	}, nil); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	inbounds, err := st.ListEnabledInboundsForUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListEnabledInboundsForUser: %v", err)
	}
	if len(inbounds) != 1 || inbounds[0].CertID != cert.ID {
		t.Fatalf("expected 1 inbound with cert_id=%d, got %+v", cert.ID, inbounds)
	}

	certs, err := st.ListCertificatesByIDs(ctx, []int64{cert.ID, cert.ID, 0, 99999})
	if err != nil {
		t.Fatalf("ListCertificatesByIDs: %v", err)
	}
	got, ok := certs[cert.ID]
	if !ok {
		t.Fatalf("certificate %d not found in result map: %+v", cert.ID, certs)
	}
	if got.Name != "e4-selfsigned" || got.Source != "selfsigned" || got.FingerprintSHA256 != "AA:BB:CC:DD" {
		t.Fatalf("unexpected certificate metadata: %+v", got)
	}
	if len(got.Domains) != 2 || got.Domains[0] != "tls.certlib.test" {
		t.Fatalf("unexpected certificate domains: %+v", got.Domains)
	}
}
