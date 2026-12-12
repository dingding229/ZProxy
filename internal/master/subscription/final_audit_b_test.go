package subscription

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func makeSelfSignedPEMForTest(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestBM04_XHTTPSplitClearsOriginSelfSignedPin(t *testing.T) {
	privBytes := make([]byte, 32)
	for i := range privBytes {
		privBytes[i] = byte(i + 1)
	}
	privKey := base64.RawURLEncoding.EncodeToString(privBytes)

	certPEM := makeSelfSignedPEMForTest(t, "origin.example.com")
	certID := int64(77)

	nodes := ExpandNodes(ExpandInput{
		User: store.User{
			ID:      1,
			Name:    "alice",
			UUID:    "11111111-2222-3333-4444-555555555555",
			Enabled: true,
		},
		Nodes: map[int64]store.Node{
			1: {ID: 1, Name: "HK-1", Address: "198.51.100.10", Enabled: true},
		},
		Certs: map[int64]store.Certificate{
			certID: {
				ID:      certID,
				Name:    "origin-selfsigned",
				Source:  "selfsigned",
				Domains: []string{"origin.example.com"},
				CertPEM: certPEM,
			},
		},
		Inbounds: []store.Inbound{
			{
				ID:           14,
				NodeID:       1,
				Name:         "vless-xhttp-up",
				Protocol:     wire.ProtoVLESS,
				Port:         8443,
				Enabled:      true,
				CertID:       certID,
				SettingsJSON: `{"transport":{"type":"xhttp","xhttp":{"path":"/up","mode":"auto"}},"security":{"type":"tls","server_name":"origin.example.com"}}`,
			},
		},
		XHTTPSplits: map[int64]store.XHTTPSplitDetail{
			14: {
				Split: store.XHTTPSplit{
					InboundID:         14,
					DownloadInboundID: 99,
					CDNHost:           "cdn.example.com",
					CDNPort:           443,
				},
				DownloadNodeAddress: "198.51.100.10",
				DownloadInbound: store.Inbound{
					ID:           99,
					NodeID:       1,
					Protocol:     wire.ProtoVLESS,
					Port:         4443,
					Enabled:      true,
					SettingsJSON: `{"transport":{"type":"xhttp"},"security":{"type":"reality","reality":{"private_key":"` + privKey + `","server_names":["www.microsoft.com"],"short_ids":["abcd"]}}}`,
				},
			},
		},
	})
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	n := nodes[0]
	if n.Server != "cdn.example.com" || n.SNI != "cdn.example.com" {
		t.Fatalf("expected uplink switched to CDN, got server=%q sni=%q", n.Server, n.SNI)
	}
	if n.Insecure || n.PinSHA256 != "" || n.PubKeySHA256 != "" || n.CertPEM != "" {
		t.Fatalf("expected origin self-signed pinning cleared, got insecure=%v pin=%q pub=%q certLen=%d",
			n.Insecure, n.PinSHA256, n.PubKeySHA256, len(n.CertPEM))
	}

	clashOut := Render(TargetClash, nodes).Content
	if strings.Contains(clashOut, "fingerprint:") && !strings.Contains(clashOut, "client-fingerprint:") {
		t.Fatalf("clash output must not pin origin cert fingerprint:\n%s", clashOut)
	}
	for _, line := range strings.Split(clashOut, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "fingerprint:") {
			t.Fatalf("clash output unexpectedly contains origin fingerprint line: %s", line)
		}
	}

	uriOut := Render(TargetURI, nodes).Content
	if strings.Contains(uriOut, "pcs=") || strings.Contains(uriOut, "allowInsecure=1") {
		t.Fatalf("URI output must not pin origin cert or set allowInsecure:\n%s", uriOut)
	}
}
