package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func genTestSelfSignedPEM(t *testing.T, dnsName string) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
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
	certBuf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBuf := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBuf), string(keyBuf)
}

func TestH3CertRecoveryReentryTriggersNodeRepush(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := writeFileHelper(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+dataDir+"\n")); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load cfg: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	certSvc := certs.NewService(st, dataDir, log)
	h := hub.New(st, log, hub.WithCertResolver(certSvc))
	t.Cleanup(func() { h.Close() })
	srv := server.New(&cfg, st, authSvc, h, log, server.WithCerts(certSvc))
	// 1. 管理员登录
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginRR.Code, loginRR.Body.String())
	}
	adminCookies := loginRR.Result().Cookies()

	// 2. 通过 API 上传一张有效证书
	certPEM, keyPEM := genTestSelfSignedPEM(t, "h3-recover.example.com")
	uploadBody, _ := json.Marshal(map[string]any{
		"name":     "h3-cert",
		"cert_pem": certPEM,
		"key_pem":  keyPEM,
	})
	upReq := httptest.NewRequest(http.MethodPost, "/api/certificates/upload", bytes.NewReader(uploadBody))
	upReq.Header.Set("Content-Type", "application/json")
	for _, c := range adminCookies {
		upReq.AddCookie(c)
	}
	upRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRR, upReq)
	if upRR.Code != http.StatusCreated {
		t.Fatalf("upload cert failed: %d %s", upRR.Code, upRR.Body.String())
	}
	var certResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(upRR.Body.Bytes(), &certResp); err != nil || certResp.ID <= 0 {
		t.Fatalf("unmarshal cert id: %v body=%s", err, upRR.Body.String())
	}

	// 3. 创建节点 + 1 个健康 socks5 入站 + 1 个引用该证书的 anytls 入站
	token, _ := auth.RandomToken()
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-h3-rec", Address: "1.2.3.4", TokenHash: auth.HashToken(token)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "good-socks", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create socks inbound: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "cert-anytls", Protocol: wire.ProtoAnyTLS,
		Listen: "::", Port: 8443, SettingsJSON: fmt.Sprintf(`{"cert_id":%d}`, certResp.ID), Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create anytls inbound: %v", err)
	}

	// 4. 模拟主密钥轮换/恢复后证书需要重新录入（needs_reentry = 1）
	if err := st.MarkCertificateNeedsReentry(ctx, certResp.ID); err != nil {
		t.Fatalf("mark needs_reentry: %v", err)
	}

	// 确认 certs.Service 确实返回 ErrCertNeedsReentry
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.CloseNow()

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion: "test-1", ProtocolVersion: wire.ProtocolVersion,
	})
	if err := conn.Write(dctx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	// 读取初始消息直到拿到 config.apply
	var firstApply wire.ConfigApply
	for i := 0; i < 6; i++ {
		_, raw, rerr := conn.Read(dctx)
		if rerr != nil {
			t.Fatalf("read initial msg %d: %v", i, rerr)
		}
		env, derr := wire.Decode(raw)
		if derr == nil && env.Type == wire.TypeConfigApply {
			_ = json.Unmarshal(env.Data, &firstApply)
			break
		}
	}
	if len(firstApply.Inbounds) != 1 || firstApply.Inbounds[0].Tag != "good-socks" {
		t.Fatalf("expected only good-socks while cert needs_reentry, got %+v", firstApply.Inbounds)
	}

	// 5. 管理员重新录入证书（PUT /api/certificates/{id}）→ 必须自动 bump revision 并重新下发给关联节点
	certPEM2, keyPEM2 := genTestSelfSignedPEM(t, "h3-recover.example.com")
	putBody, _ := json.Marshal(map[string]any{
		"cert_pem": certPEM2,
		"key_pem":  keyPEM2,
	})
	putReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/certificates/%d", certResp.ID), bytes.NewReader(putBody))
	putReq.Header.Set("Content-Type", "application/json")
	for _, c := range adminCookies {
		putReq.AddCookie(c)
	}
	putRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRR, putReq)
	if putRR.Code != http.StatusOK {
		t.Fatalf("re-enter cert failed: %d %s", putRR.Code, putRR.Body.String())
	}

	// Agent 必须收到包含 2 个入站的新 config.apply
	var recoveredApply wire.ConfigApply
	for i := 0; i < 6; i++ {
		_, raw, rerr := conn.Read(dctx)
		if rerr != nil {
			t.Fatalf("read recovered msg %d: %v", i, rerr)
		}
		env, derr := wire.Decode(raw)
		if derr == nil && env.Type == wire.TypeConfigApply {
			_ = json.Unmarshal(env.Data, &recoveredApply)
			if len(recoveredApply.Inbounds) == 2 {
				break
			}
		}
	}
	if len(recoveredApply.Inbounds) != 2 {
		t.Fatalf("expected both inbounds pushed after cert re-entry recovery, got %+v", recoveredApply.Inbounds)
	}
	if recoveredApply.Revision <= firstApply.Revision {
		t.Fatalf("expected revision to bump on cert recovery: first=%d recovered=%d", firstApply.Revision, recoveredApply.Revision)
	}

	// 避免未使用变量警告
	_ = h
	_ = certs.ErrCertNeedsReentry
	_ = server.PortalSessionCookieName
}
