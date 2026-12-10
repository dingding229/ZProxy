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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genSelfSignedSite(t *testing.T, dnsName string) SiteConfig {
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
	return SiteConfig{
		CertPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		ServerNames: []string{dnsName},
	}
}

func assertCaddyHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("Server"); got != "Caddy" {
		t.Fatalf("Server header = %q, want Caddy", got)
	}
	if alt := resp.Header.Get("Alt-Svc"); alt != "" {
		t.Fatalf("Alt-Svc must be empty, got %q", alt)
	}
	for k, vals := range resp.Header {
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), "nginx") {
				t.Fatalf("header %s=%q must not mention nginx", k, v)
			}
		}
	}
}

func TestDecoyTLSProtocolsALPNAndDefaultMode(t *testing.T) {
	mgr := NewManager(nil)
	mgr.ticketRotateInterval = 50 * time.Millisecond
	defer mgr.Close()

	s1 := genSelfSignedSite(t, "alpha.example.test")
	s2 := genSelfSignedSite(t, "beta.example.test")

	addr, err := mgr.Sync([]SiteConfig{s1, s2})
	if err != nil {
		t.Fatalf("Sync start: %v", err)
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("expected loopback addr, got %q", addr)
	}

	// 1. TLS 1.3 + h2 客户端
	for _, host := range []string{"alpha.example.test", "beta.example.test"} {
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: true, //nolint:gosec
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h2", "http/1.1"},
			},
		}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("TLS1.3+h2 GET %s: %v", host, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if len(body) != 0 {
			t.Fatalf("default mode expected empty body, got %q", string(body))
		}
		assertCaddyHeaders(t, resp)
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %+v", resp.TLS)
		}
		if resp.TLS.NegotiatedProtocol != "h2" {
			t.Fatalf("expected ALPN h2, got %q", resp.TLS.NegotiatedProtocol)
		}
		if len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0].Subject.CommonName != host {
			t.Fatalf("expected cert CN=%q, got %+v", host, resp.TLS.PeerCertificates)
		}
	}

	// 2. TLS 1.2-only 客户端（Caddy 默认允许 TLS 1.2）
	{
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName:         "alpha.example.test",
				InsecureSkipVerify: true, //nolint:gosec
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tls.VersionTLS12,
				NextProtos:         []string{"h2", "http/1.1"},
			},
		}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("TLS1.2-only GET: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("TLS1.2-only expected 200, got %d", resp.StatusCode)
		}
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS12 {
			t.Fatalf("expected TLS 1.2, got %+v", resp.TLS)
		}
		assertCaddyHeaders(t, resp)
	}

	// 3. HTTP/1.1-only 客户端
	{
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
			TLSClientConfig: &tls.Config{
				ServerName:         "alpha.example.test",
				InsecureSkipVerify: true, //nolint:gosec
				NextProtos:         []string{"http/1.1"},
			},
		}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("HTTP/1.1-only GET: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTP/1.1-only expected 200, got %d", resp.StatusCode)
		}
		if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 {
			t.Fatalf("expected HTTP/1.1, got %s", resp.Proto)
		}
		if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" {
			t.Fatalf("expected ALPN http/1.1, got %+v", resp.TLS)
		}
		assertCaddyHeaders(t, resp)
	}

	// 等待会话票据轮换至少触发一次（配合 -race 验证无竞争）
	time.Sleep(120 * time.Millisecond)

	// 4. 热更新证书列表后监听端口不变，且新证书立即生效
	s3 := genSelfSignedSite(t, "gamma.example.test")
	addr2, err := mgr.Sync([]SiteConfig{s3})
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

	// 5. 清空站点后自动关闭诱饵站点并释放端口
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

func TestDecoyStaticModeAndEscapeProtection(t *testing.T) {
	rootDir := t.TempDir()
	secretDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(rootDir, "index.html"), []byte("<h1>Static Home</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "hello.txt"), []byte("0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "nolist"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "nolist", "file.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(secretDir, "outside.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET_OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 创建指向外部目录的符号链接
	if err := os.Symlink(secretFile, filepath.Join(rootDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	site := genSelfSignedSite(t, "static.example.test")
	site.Mode = ModeStatic
	site.StaticDir = rootDir

	mgr := NewManager(nil)
	defer mgr.Close()
	addr, err := mgr.Sync([]SiteConfig{site})
	if err != nil {
		t.Fatalf("Sync static: %v", err)
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			ServerName:         "static.example.test",
			InsecureSkipVerify: true, //nolint:gosec
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	// 1. 根路径返回 index.html，带 Content-Type / Last-Modified / ETag / Server: Caddy
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "<h1>Static Home</h1>" {
		t.Fatalf("GET / = %d %q", resp.StatusCode, string(body))
	}
	assertCaddyHeaders(t, resp)
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("unexpected Content-Type: %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Last-Modified") == "" || resp.Header.Get("Etag") == "" {
		t.Fatalf("expected Last-Modified and ETag, got %v", resp.Header)
	}

	// 2. Range 请求返回 206 Partial Content
	req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/hello.txt", nil)
	req.Header.Set("Range", "bytes=0-3")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("Range GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(body) != "0123" {
		t.Fatalf("Range GET = %d %q, want 206 '0123'", resp.StatusCode, string(body))
	}
	assertCaddyHeaders(t, resp)

	// 3. 目录无 index.html -> 关闭目录列表返回 404 空响应体
	resp, err = client.Get("https://" + addr + "/nolist/")
	if err != nil {
		t.Fatalf("GET /nolist/: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
		t.Fatalf("GET /nolist/ = %d %q, want 404 empty", resp.StatusCode, string(body))
	}
	assertCaddyHeaders(t, resp)

	// 4. 路径穿越 .. 被拒绝
	req, _ = http.NewRequest(http.MethodGet, "https://"+addr+"/../outside.txt", nil)
	req.URL.RawPath = "/../outside.txt"
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("traversal GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || strings.Contains(string(body), "TOP_SECRET") {
		t.Fatalf("traversal GET = %d %q, want 404", resp.StatusCode, string(body))
	}

	// 5. 符号链接逃逸被 os.Root 拒绝
	resp, err = client.Get("https://" + addr + "/escape.txt")
	if err != nil {
		t.Fatalf("symlink GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || strings.Contains(string(body), "TOP_SECRET") {
		t.Fatalf("symlink escape GET = %d %q, want 404", resp.StatusCode, string(body))
	}
	assertCaddyHeaders(t, resp)

	// 6. 非 GET/HEAD 返回 405
	resp, err = client.Post("https://"+addr+"/", "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatalf("POST /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST / = %d, want 405", resp.StatusCode)
	}
	assertCaddyHeaders(t, resp)
}

func TestDecoyProxyModeHeadersAnd502(t *testing.T) {
	var seenHost string
	var seenXFF, seenVia, seenForwarded string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenXFF = r.Header.Get("X-Forwarded-For")
		seenVia = r.Header.Get("Via")
		seenForwarded = r.Header.Get("Forwarded")
		w.Header().Set("Server", "nginx/1.26.2")
		w.Header().Set("Alt-Svc", `h3=":443"; ma=2592000`)
		w.Header().Set("X-Powered-By", "PHP/8.3")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer upstream.Close()

	site := genSelfSignedSite(t, "proxy.example.test")
	site.Mode = ModeProxy
	site.Upstream = upstream.URL

	mgr := NewManager(nil)
	defer mgr.Close()
	addr, err := mgr.Sync([]SiteConfig{site})
	if err != nil {
		t.Fatalf("Sync proxy: %v", err)
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			ServerName:         "proxy.example.test",
			InsecureSkipVerify: true, //nolint:gosec
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/hello", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Via", "1.1 test-proxy")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "proxied-ok" {
		t.Fatalf("proxy GET = %d %q, want 200 proxied-ok", resp.StatusCode, string(body))
	}
	assertCaddyHeaders(t, resp)
	if resp.Header.Get("X-Powered-By") != "" {
		t.Fatalf("X-Powered-By should be stripped, got %q", resp.Header.Get("X-Powered-By"))
	}
	if seenXFF != "" || seenVia != "" || seenForwarded != "" {
		t.Fatalf("upstream received proxy headers: XFF=%q Via=%q Forwarded=%q", seenXFF, seenVia, seenForwarded)
	}
	wantHost := strings.TrimPrefix(upstream.URL, "http://")
	if seenHost != wantHost {
		t.Fatalf("upstream Host = %q, want %q", seenHost, wantHost)
	}

	// 上游不可达时返回 Caddy 风格 502 空响应
	upstream.Close()
	resp, err = client.Get("https://" + addr + "/down")
	if err != nil {
		t.Fatalf("proxy 502 GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || len(body) != 0 {
		t.Fatalf("unreachable upstream = %d %q, want 502 empty", resp.StatusCode, string(body))
	}
	assertCaddyHeaders(t, resp)
}
