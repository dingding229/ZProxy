package decoy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func genSelfSignedCert(t *testing.T, dnsName string) CertPair {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return CertPair{
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
	}
}

func TestDecoyManagerLifecycleAndSNI(t *testing.T) {
	mgr := NewManager(nil)
	defer mgr.Close()

	c1 := genSelfSignedCert(t, "alpha.example.test")
	c2 := genSelfSignedCert(t, "beta.example.test")

	addr, err := mgr.Sync([]CertPair{c1, c2})
	if err != nil {
		t.Fatalf("Sync start: %v", err)
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("expected loopback addr, got %q", addr)
	}

	// 验证 TLS 1.3 + ALPN h2 + 按 SNI 选择对应证书 + 正常静态页响应
	for _, host := range []string{"alpha.example.test", "beta.example.test"} {
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: true, //nolint:gosec
				NextProtos:         []string{"h2", "http/1.1"},
			},
		}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("GET %s: %v", host, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %+v", resp.TLS)
		}
		if resp.TLS.NegotiatedProtocol != "h2" {
			t.Fatalf("expected ALPN h2, got %q", resp.TLS.NegotiatedProtocol)
		}
		if len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0].Subject.CommonName != host {
			t.Fatalf("expected cert CN=%q, got %+v", host, resp.TLS.PeerCertificates)
		}
		lower := strings.ToLower(string(body))
		if strings.Contains(lower, "zproxy") || strings.Contains(lower, "proxy") {
			t.Fatalf("decoy body must not mention proxy/zproxy: %s", string(body))
		}
	}

	// 热更新证书列表后监听端口不变，且新证书立即生效
	c3 := genSelfSignedCert(t, "gamma.example.test")
	addr2, err := mgr.Sync([]CertPair{c3})
	if err != nil {
		t.Fatalf("Sync hot reload: %v", err)
	}
	if addr2 != addr {
		t.Fatalf("expected same addr on hot reload, got %q want %q", addr2, addr)
	}
	conn, err := tls.Dial("tcp", addr2, &tls.Config{
		ServerName:         "gamma.example.test",
		InsecureSkipVerify: true, //nolint:gosec
	})
	if err != nil {
		t.Fatalf("dial gamma: %v", err)
	}
	if got := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "gamma.example.test" {
		t.Fatalf("expected hot-reloaded cert gamma.example.test, got %q", got)
	}
	_ = conn.Close()

	// 清空证书后自动关闭诱饵站点并释放端口
	emptyAddr, err := mgr.Sync(nil)
	if err != nil {
		t.Fatalf("Sync empty: %v", err)
	}
	if emptyAddr != "" || mgr.Addr() != "" {
		t.Fatalf("expected empty addr after Sync(nil), got %q / %q", emptyAddr, mgr.Addr())
	}
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected decoy port %s closed after Sync(nil)", addr)
	}
}
