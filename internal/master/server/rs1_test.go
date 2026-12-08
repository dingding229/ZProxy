package server_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/certs"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func genTestCertPEM(t *testing.T, domains []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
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
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func genTestRealityPrivKey(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen x25519: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes())
}

func TestRS1RealitySelfStealAndAutoTag(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookies := loginTestAdmin(t, srv)

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 创建节点 VPS-JP-01
	nodeRR := doJSON(http.MethodPost, "/api/nodes", `{"name":"VPS-JP-01","address":"203.0.113.10"}`)
	if nodeRR.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", nodeRR.Code, nodeRR.Body.String())
	}
	var nodeResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(nodeRR.Body.Bytes(), &nodeResp)
	nodeID := nodeResp.Node.ID

	// 2. 上传两张证书：有效通配符证书 & 已过期证书
	validCertPEM, validKeyPEM := genTestCertPEM(t, []string{"*.self.example.com", "self.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	uploadBody, _ := json.Marshal(map[string]any{
		"name":     "self-wildcard",
		"cert_pem": validCertPEM,
		"key_pem":  validKeyPEM,
	})
	certRR := doJSON(http.MethodPost, "/api/certificates/upload", string(uploadBody))
	if certRR.Code != http.StatusCreated {
		t.Fatalf("upload valid cert: %d %s", certRR.Code, certRR.Body.String())
	}
	var certResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(certRR.Body.Bytes(), &certResp)
	validCertID := certResp.ID

	// 模拟证书在上传后过期：直接写入 store 测试入站创建时的过期拦截
	expCertPEM, expKeyPEM := genTestCertPEM(t, []string{"old.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	expCert, err := st.CreateCertificate(context.Background(), store.Certificate{
		Name:      "expired-cert",
		Domains:   []string{"old.example.com"},
		Source:    "upload",
		CertPEM:   expCertPEM,
		KeyPEMEnc: expKeyPEM,
		NotBefore: time.Now().Add(-48 * time.Hour).Unix(),
		NotAfter:  time.Now().Add(-24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("create expired cert: %v", err)
	}
	expCertID := expCert.ID

	privKey := genTestRealityPrivKey(t)

	// 3. 校验：使用已过期证书建「偷自己」Reality 入站 → 400 中文错误
	badExpBody := fmt.Sprintf(`{
		"protocol":"vless","port":443,"settings":{
			"flow":"xtls-rprx-vision","decryption":"none","udp":true,
			"transport":{"type":"tcp"},
			"security":{"type":"reality","cert_id":%d,"reality":{"server_names":["old.example.com"],"private_key":%q,"short_ids":["a1b2"]}}
		}
	}`, expCertID, privKey)
	if rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), badExpBody); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "已过期") {
		t.Fatalf("expected 400 expired cert error, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. 校验：域名未被证书覆盖 → 400 中文错误
	badDomBody := fmt.Sprintf(`{
		"protocol":"vless","port":443,"settings":{
			"flow":"xtls-rprx-vision","decryption":"none","udp":true,
			"transport":{"type":"tcp"},
			"security":{"type":"reality","cert_id":%d,"reality":{"server_names":["other.example.com"],"private_key":%q,"short_ids":["a1b2"]}}
		}
	}`, validCertID, privKey)
	if rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), badDomBody); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "未被证书") {
		t.Fatalf("expected 400 uncovered domain error, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. 合法「偷自己」VLESS + Reality（通配符覆盖 a.self.example.com，不填 tag 自动生成 vpsjp01-reality-443）
	okBody := fmt.Sprintf(`{
		"protocol":"vless","port":443,"settings":{
			"flow":"xtls-rprx-vision","decryption":"none","udp":true,
			"transport":{"type":"tcp"},
			"security":{"type":"reality","cert_id":%d,"reality":{"server_names":["a.self.example.com"],"private_key":%q,"short_ids":["a1b2"]}}
		}
	}`, validCertID, privKey)
	okRR := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), okBody)
	if okRR.Code != http.StatusCreated {
		t.Fatalf("create self-steal reality inbound failed: %d %s", okRR.Code, okRR.Body.String())
	}
	if strings.Contains(okRR.Body.String(), "self_key_pem") || strings.Contains(okRR.Body.String(), "PRIVATE KEY") {
		t.Fatalf("create response leaked self_key_pem: %s", okRR.Body.String())
	}
	var inbResp struct {
		ID      int64  `json:"id"`
		Tag     string `json:"tag"`
		CertRef *struct {
			ID int64 `json:"id"`
		} `json:"cert_ref"`
	}
	_ = json.Unmarshal(okRR.Body.Bytes(), &inbResp)
	if inbResp.Tag != "vpsjp01-reality-443" {
		t.Fatalf("expected auto tag vpsjp01-reality-443, got %q", inbResp.Tag)
	}
	if inbResp.CertRef == nil || inbResp.CertRef.ID != validCertID {
		t.Fatalf("expected cert_ref.id=%d, got %+v", validCertID, inbResp.CertRef)
	}

	// 6. 同节点再建一个相同端口类型（空 tag）→ 自动追加 -2（这里换端口测试另一协议，再测同端口冲突）
	ss1 := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), `{"protocol":"shadowsocks","port":8388,"settings":{"method":"aes-128-gcm","udp":true}}`)
	if ss1.Code != http.StatusCreated {
		t.Fatalf("create ss1: %d %s", ss1.Code, ss1.Body.String())
	}
	var ss1Resp struct{ Tag string `json:"tag"` }
	_ = json.Unmarshal(ss1.Body.Bytes(), &ss1Resp)
	if ss1Resp.Tag != "vpsjp01-ss-8388" {
		t.Fatalf("expected auto tag vpsjp01-ss-8388, got %q", ss1Resp.Tag)
	}

	// 预先建一个占用 vpsjp01-socks5-1080 的入站，再不传 tag 建同端口（换不同端口先模拟 tag 冲突：先手动用 vpsjp01-socks5-1081 占位，再空 tag 建 1081）
	occ := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), `{"tag":"vpsjp01-socks5-1081","protocol":"socks5","port":1080,"settings":{"udp":true}}`)
	if occ.Code != http.StatusCreated {
		t.Fatalf("create occ: %d %s", occ.Code, occ.Body.String())
	}
	s2 := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), `{"protocol":"socks5","port":1081,"settings":{"udp":true}}`)
	if s2.Code != http.StatusCreated {
		t.Fatalf("create s2: %d %s", s2.Code, s2.Body.String())
	}
	var s2Resp struct{ Tag string `json:"tag"` }
	_ = json.Unmarshal(s2.Body.Bytes(), &s2Resp)
	if s2Resp.Tag != "vpsjp01-socks5-1081-2" {
		t.Fatalf("expected collision auto tag vpsjp01-socks5-1081-2, got %q", s2Resp.Tag)
	}

	// 7. 验证真实 certs.Service.ResolveInboundSettings + configbuild.BuildForNode 正确展开 self_cert_pem / self_key_pem
	ctx := context.Background()
	dbInb, err := st.GetInbound(ctx, inbResp.ID)
	if err != nil {
		t.Fatalf("get db inbound: %v", err)
	}
	if strings.Contains(dbInb.SettingsJSON, "self_key_pem") || dbInb.CertID != validCertID {
		t.Fatalf("db inbound should store cert_id=%d without self_key_pem, got cert_id=%d json=%s", validCertID, dbInb.CertID, dbInb.SettingsJSON)
	}
	// 用独立 certs.Service 创建一张加密证书并验证 ResolveInboundSettings + BuildForNode 完整链路
	certSvc := certs.NewService(st, t.TempDir(), nil)
	encKey, err := certSvc.EncryptKey([]byte(validKeyPEM))
	if err != nil {
		t.Fatalf("certSvc.EncryptKey: %v", err)
	}
	uploadedCert, err := st.CreateCertificate(ctx, store.Certificate{
		Name:      "resolve-test",
		Domains:   []string{"*.self.example.com", "self.example.com"},
		Source:    "upload",
		CertPEM:   validCertPEM,
		KeyPEMEnc: encKey,
		NotBefore: time.Now().Add(-time.Hour).Unix(),
		NotAfter:  time.Now().Add(30 * 24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("st.CreateCertificate: %v", err)
	}
	rawWithCert := json.RawMessage(fmt.Sprintf(`{"flow":"xtls-rprx-vision","decryption":"none","udp":true,"transport":{"type":"tcp"},"security":{"type":"reality","cert_id":%d,"reality":{"server_names":["a.self.example.com"],"private_key":%q,"short_ids":["a1b2"]}}}`, uploadedCert.ID, privKey))
	resolved, err := certSvc.ResolveInboundSettings(ctx, wire.ProtoVLESS, rawWithCert)
	if err != nil {
		t.Fatalf("ResolveInboundSettings: %v", err)
	}
	var resolvedVS wire.VLESSSettings
	if err := json.Unmarshal(resolved, &resolvedVS); err != nil {
		t.Fatalf("unmarshal resolved vless: %v", err)
	}
	if resolvedVS.Security.Reality == nil || resolvedVS.Security.Reality.SelfCertPEM != validCertPEM || resolvedVS.Security.Reality.SelfKeyPEM != validKeyPEM {
		t.Fatalf("expected resolved self_cert_pem & self_key_pem, got %+v", resolvedVS.Security.Reality)
	}
	if _, err := configbuild.BuildForNodeWithResolver(ctx, st, nodeID, staticCertResolver{certPEM: validCertPEM, keyPEM: validKeyPEM}); err != nil {
		t.Fatalf("BuildForNodeWithResolver: %v", err)
	}
}

type staticCertResolver struct {
	certPEM string
	keyPEM  string
}

func (r staticCertResolver) ResolveInboundSettings(_ context.Context, protocol string, raw json.RawMessage) (json.RawMessage, error) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return raw, nil
	}
	if protocol == wire.ProtoVLESS {
		if sec, ok := top["security"].(map[string]any); ok {
			if sec["type"] == "reality" {
				if _, has := sec["cert_id"]; has {
					delete(sec, "cert_id")
					if rl, ok := sec["reality"].(map[string]any); ok {
						rl["self_cert_pem"] = r.certPEM
						rl["self_key_pem"] = r.keyPEM
					}
				}
			}
		}
	}
	b, _ := json.Marshal(top)
	return b, nil
}
