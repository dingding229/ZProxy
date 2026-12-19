package server_test

import (
	"context"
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
	"zproxy/internal/master/store"
)

func genExpiredCertPEM(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "expired.example.com"},
		DNSNames:     []string{"expired.example.com"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestM5AnyTLSInboundAPIAndSelfSigned(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	node, _ := st.CreateNodeAtomic(context.Background(), store.CreateNodeAtomicParams{Name: "anytls-node", Address: "1.2.3.4", TokenHash: "h1"})

	// 1. 生成自签证书
	ssReq := httptest.NewRequest(http.MethodPost, "/api/inbounds/anytls-selfsigned", strings.NewReader(`{"server_name":"anytls.example.com"}`))
	ssReq.Header.Set("Content-Type", "application/json")
	ssReq.AddCookie(cookie)
	ssRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ssRR, ssReq)
	if ssRR.Code != http.StatusOK {
		t.Fatalf("anytls-selfsigned: %d %s", ssRR.Code, ssRR.Body.String())
	}
	var ssResp struct {
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
		CertInfo struct {
			SubjectCN string   `json:"subject_cn"`
			SANs      []string `json:"sans"`
			NotAfter  int64    `json:"not_after"`
		} `json:"cert_info"`
	}
	if err := json.Unmarshal(ssRR.Body.Bytes(), &ssResp); err != nil {
		t.Fatalf("unmarshal selfsigned: %v", err)
	}
	if !strings.Contains(ssResp.CertPEM, "BEGIN CERTIFICATE") || !strings.Contains(ssResp.KeyPEM, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("unexpected PEMs")
	}
	if ssResp.CertInfo.SubjectCN != "anytls.example.com" || ssResp.CertInfo.NotAfter < time.Now().AddDate(9, 0, 0).Unix() {
		t.Fatalf("unexpected cert_info: %+v", ssResp.CertInfo)
	}

	// 2. 拒绝过期证书与非法 padding_scheme
	expCert, expKey := genExpiredCertPEM(t)
	expBody, _ := json.Marshal(map[string]any{
		"tag":      "at-exp",
		"protocol": "anytls",
		"port":     8443,
		"settings": map[string]any{"cert_pem": expCert, "key_pem": expKey},
	})
	expReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(string(expBody)))
	expReq.Header.Set("Content-Type", "application/json")
	expReq.AddCookie(cookie)
	expRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(expRR, expReq)
	if expRR.Code != http.StatusBadRequest || !strings.Contains(expRR.Body.String(), "expired") {
		t.Fatalf("expected 400 for expired cert, got %d %s", expRR.Code, expRR.Body.String())
	}

	badPadBody, _ := json.Marshal(map[string]any{
		"tag":      "at-badpad",
		"protocol": "anytls",
		"port":     8443,
		"settings": map[string]any{
			"cert_pem":       ssResp.CertPEM,
			"key_pem":        ssResp.KeyPEM,
			"padding_scheme": []string{"0=10-20"}, // missing stop
		},
	})
	badPadReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(string(badPadBody)))
	badPadReq.Header.Set("Content-Type", "application/json")
	badPadReq.AddCookie(cookie)
	badPadRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badPadRR, badPadReq)
	if badPadRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad padding_scheme, got %d %s", badPadRR.Code, badPadRR.Body.String())
	}

	// 3. 合法创建 anytls 入站：响应、详情、列表均不得包含 key_pem，但包含 cert_info
	createBody, _ := json.Marshal(map[string]any{
		"tag":      "at-main",
		"protocol": "anytls",
		"port":     8443,
		"settings": map[string]any{
			"cert_pem":       ssResp.CertPEM,
			"key_pem":        ssResp.KeyPEM,
			"padding_scheme": []string{"stop=4", "0=30-30", "1=100-200"},
		},
	})
	cReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(string(createBody)))
	cReq.Header.Set("Content-Type", "application/json")
	cReq.AddCookie(cookie)
	cRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cRR, cReq)
	if cRR.Code != http.StatusCreated {
		t.Fatalf("create anytls: %d %s", cRR.Code, cRR.Body.String())
	}
	if strings.Contains(cRR.Body.String(), "PRIVATE KEY") || strings.Contains(cRR.Body.String(), "key_pem") {
		t.Fatalf("create response leaked key_pem: %s", cRR.Body.String())
	}
	if !strings.Contains(cRR.Body.String(), "anytls.example.com") {
		t.Fatalf("create response missing cert_info: %s", cRR.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(cRR.Body.Bytes(), &created)

	for _, urlPath := range []string{
		fmt.Sprintf("/api/inbounds/%d", created.ID),
		fmt.Sprintf("/api/nodes/%d/inbounds", node.ID),
		"/api/inbounds",
	} {
		req := httptest.NewRequest(http.MethodGet, urlPath, nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", urlPath, rr.Code)
		}
		if strings.Contains(rr.Body.String(), "PRIVATE KEY") || strings.Contains(rr.Body.String(), "key_pem") {
			t.Fatalf("GET %s leaked key_pem", urlPath)
		}
		if !strings.Contains(rr.Body.String(), "cert_info") {
			t.Fatalf("GET %s missing cert_info", urlPath)
		}
	}

	// 4. 编辑入站时不提交 key_pem，保留原私钥
	updBody, _ := json.Marshal(map[string]any{
		"port": 8444,
		"settings": map[string]any{
			"cert_pem":       ssResp.CertPEM,
			"padding_scheme": []string{"stop=3", "0=20-20"},
		},
	})
	uReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", created.ID), strings.NewReader(string(updBody)))
	uReq.Header.Set("Content-Type", "application/json")
	uReq.AddCookie(cookie)
	uRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uRR, uReq)
	if uRR.Code != http.StatusOK {
		t.Fatalf("update anytls without key_pem: %d %s", uRR.Code, uRR.Body.String())
	}
	if strings.Contains(uRR.Body.String(), "PRIVATE KEY") {
		t.Fatalf("update response leaked key_pem")
	}
	inbDB, err := st.GetInbound(context.Background(), created.ID)
	if err != nil || !strings.Contains(inbDB.SettingsJSON, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("expected original key_pem preserved in DB, err=%v", err)
	}

	// 5. 审计日志不包含私钥明文
	aReq := httptest.NewRequest(http.MethodGet, "/api/audit-logs?limit=10", nil)
	aReq.AddCookie(cookie)
	aRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(aRR, aReq)
	if strings.Contains(aRR.Body.String(), "BEGIN EC PRIVATE KEY") {
		t.Fatal("audit logs leaked private key")
	}
}
