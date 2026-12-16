package server_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeTestWildcardCertPEM(t *testing.T, dnsNames []string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestInboundTLSServerNameValidationAndEcho(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookie := loginAdminAtPath(t, srv, "")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 创建节点
	rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "hk-1", "address": "203.0.113.10"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var nodeResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &nodeResp)
	nodeID := nodeResp.Node.ID

	// 上传通配符证书 *.example.net + example.net
	certPEM, keyPEM := makeTestWildcardCertPEM(t, []string{"*.example.net", "example.net"})
	rr = doJSON(http.MethodPost, "/api/certificates/upload", map[string]any{
		"name":     "example.net",
		"cert_pem": certPEM,
		"key_pem":  keyPEM,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("upload cert: %d %s", rr.Code, rr.Body.String())
	}
	var certResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &certResp)
	certID := certResp.ID

	// 1. 合法一级子域（含大写和末尾点）应规范化为小写并成功创建，且 GET 回显 server_name
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "vless-wc",
		"protocol": "vless",
		"port":     18443,
		"settings": map[string]any{
			"decryption": "none",
			"udp":        true,
			"transport":  map[string]any{"type": "tcp"},
			"security": map[string]any{
				"type":        "tls",
				"cert_id":     certID,
				"server_name": "HK.EXAMPLE.NET.",
			},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create vless tls with wildcard subdomain: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		ID       int64           `json:"id"`
		Settings json.RawMessage `json:"settings"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !strings.Contains(string(created.Settings), `"server_name":"hk.example.net"`) {
		t.Fatalf("expected normalized server_name in create response, got %s", string(created.Settings))
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", created.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"server_name":"hk.example.net"`) {
		t.Fatalf("expected server_name echoed in GET inbound, got %d %s", rr.Code, rr.Body.String())
	}

	// 2. 多级子域、未覆盖域名、IP 格式均应返回 400 中文错误
	for _, bad := range []string{"a.b.example.net", "other.example.com", "203.0.113.10", "*.example.net"} {
		rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", created.ID), map[string]any{
			"tag":      "vless-wc",
			"protocol": "vless",
			"port":     18443,
			"settings": map[string]any{
				"decryption": "none",
				"udp":        true,
				"transport":  map[string]any{"type": "tcp"},
				"security": map[string]any{
					"type":        "tls",
					"cert_id":     certID,
					"server_name": bad,
				},
			},
		})
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "服务器域名") {
			t.Fatalf("expected 400 with Chinese 服务器域名 error for %q, got %d %s", bad, rr.Code, rr.Body.String())
		}
	}

	// 3. AnyTLS / Hysteria2 顶层 server_name 同样支持校验与回显
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "hy2-wc",
		"protocol": "hysteria2",
		"port":     18444,
		"settings": map[string]any{
			"cert_id":     certID,
			"server_name": "sg.example.net",
			"udp":         true,
		},
	})
	if rr.Code != http.StatusCreated || !strings.Contains(rr.Body.String(), `"server_name":"sg.example.net"`) {
		t.Fatalf("create hysteria2 with server_name: %d %s", rr.Code, rr.Body.String())
	}

	// 4. 内联自签证书同样校验 server_name 覆盖性
	selfCert, selfKey := makeTestWildcardCertPEM(t, []string{"self.example.com"})
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "anytls-self",
		"protocol": "anytls",
		"port":     18445,
		"settings": map[string]any{
			"security":    "tls",
			"cert_pem":    selfCert,
			"key_pem":     selfKey,
			"server_name": "wrong.example.com",
		},
	})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "服务器域名") {
		t.Fatalf("expected 400 for inline cert mismatch, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "anytls-self",
		"protocol": "anytls",
		"port":     18445,
		"settings": map[string]any{
			"security":    "tls",
			"cert_pem":    selfCert,
			"key_pem":     selfKey,
			"server_name": "self.example.com",
		},
	})
	if rr.Code != http.StatusCreated || !strings.Contains(rr.Body.String(), `"server_name":"self.example.com"`) {
		t.Fatalf("expected 201 for inline cert matching server_name, got %d %s", rr.Code, rr.Body.String())
	}
}
