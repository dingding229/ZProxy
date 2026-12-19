package certs_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	. "zproxy/internal/master/certs"
	impl "zproxy/internal/master/mod/certs"

	"zproxy/internal/master/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeLeafAndCA(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (leafPEM, caPEM, keyPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return leafPEM, caPEM, keyPEM
}

func TestParseAndValidateBundle(t *testing.T) {
	now := time.Now().UTC()

	// 1. Valid self-signed
	ssCert, ssKey, meta, err := GenerateSelfSigned([]string{"example.com", "sub.example.com"}, 30)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	if len(meta.Domains) != 2 || meta.FingerprintSHA256 == "" {
		t.Fatalf("unexpected selfsigned meta: %+v", meta)
	}
	if _, err := ParseAndValidateBundle(ssCert, ssKey, now); err != nil {
		t.Fatalf("valid selfsigned rejected: %v", err)
	}

	// 2. Key mismatch
	_, otherKey, _, err := GenerateSelfSigned([]string{"other.com"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAndValidateBundle(ssCert, otherKey, now); err == nil {
		t.Fatalf("expected error on mismatched key")
	}

	// 3. Expired certificate
	expLeaf, expCA, expKey := makeLeafAndCA(t, []string{"expired.example.com"}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	if _, err := ParseAndValidateBundle(expLeaf+expCA, expKey, now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired error, got %v", err)
	}

	// 4. Non-self-signed leaf missing intermediate cert -> rejected
	leaf, ca, key := makeLeafAndCA(t, []string{"chain.example.com"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	if _, err := ParseAndValidateBundle(leaf, key, now); err == nil || !strings.Contains(err.Error(), "intermediate") {
		t.Fatalf("expected missing intermediate error, got %v", err)
	}

	// 5. Complete chain (leaf + CA) -> accepted
	chainMeta, err := ParseAndValidateBundle(leaf+ca, key, now)
	if err != nil {
		t.Fatalf("expected complete chain to succeed, got: %v", err)
	}
	if chainMeta.Issuer != "Test Root CA" {
		t.Fatalf("unexpected issuer: %q", chainMeta.Issuer)
	}
}

func TestEncryptRoundTripAndKeyMismatch(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	key1 := []byte("0123456789abcdef0123456789abcdef")
	key2 := []byte("fedcba9876543210fedcba9876543210")

	svc1 := NewService(st, t.TempDir(), nil, WithMasterKey(key1))
	enc, err := svc1.EncryptKey([]byte("super-secret-pem"))
	if err != nil {
		t.Fatalf("EncryptKey: %v", err)
	}
	plain, err := svc1.DecryptKey(enc)
	if err != nil || string(plain) != "super-secret-pem" {
		t.Fatalf("DecryptKey mismatch: %q, err=%v", string(plain), err)
	}

	// Store cert, dns cred, acme account encrypted with key1
	certPEM, keyPEM, meta, err := GenerateSelfSigned([]string{"a.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	encCertKey, _ := svc1.EncryptKey([]byte(keyPEM))
	c, err := st.CreateCertificate(ctx, store.Certificate{
		Name: "c1", Domains: meta.Domains, Source: "selfsigned",
		CertPEM: certPEM, KeyPEMEnc: encCertKey, NotBefore: meta.NotBefore, NotAfter: meta.NotAfter,
		Issuer: meta.Issuer, FingerprintSHA256: meta.FingerprintSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	encTok, _ := svc1.EncryptKey([]byte("cf-token-123"))
	cred, err := st.CreateDNSCredential(ctx, store.DNSCredential{
		Name: "cf1", Provider: "cloudflare", TokenEnc: encTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	encAcct, _ := svc1.EncryptKey([]byte("acme-key"))
	_, err = st.UpsertACMEAccount(ctx, store.ACMEAccount{
		DirectoryURL: LetsEncryptStaging, Email: "a@b.c", KeyPEMEnc: encAcct, KID: "https://acme/acct/1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Switch to key2 and trigger HandleKeyMismatch
	svc2 := NewService(st, t.TempDir(), nil, WithMasterKey(key2))
	if err := svc2.HandleKeyMismatch(ctx); err != nil {
		t.Fatalf("HandleKeyMismatch: %v", err)
	}

	gotCert, _ := st.GetCertificate(ctx, c.ID)
	if !gotCert.NeedsReentry {
		t.Fatalf("expected cert needs_reentry=true")
	}
	gotCred, _ := st.GetDNSCredential(ctx, cred.ID)
	if !gotCred.NeedsReentry {
		t.Fatalf("expected dns cred needs_reentry=true")
	}
	accts, _ := st.ListACMEAccounts(ctx)
	if len(accts) != 1 || !accts[0].NeedsReentry {
		t.Fatalf("expected acme account needs_reentry=true")
	}
	if _, _, err := svc2.ResolveCertMaterial(ctx, c.ID); !errors.Is(err, ErrCertNeedsReentry) {
		t.Fatalf("expected ErrCertNeedsReentry, got %v", err)
	}
}

func TestCloudflareProviderHTTPTest(t *testing.T) {
	var (
		mu         sync.Mutex
		createdRec string
		deletedRec bool
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-cf-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"status": "active"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "zone-1", "name": "example.com", "status": "active"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-1/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			createdRec = body["name"].(string) + "=" + body["content"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rec-99"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/zone-1/dns_records/rec-99":
			deletedRec = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	p := NewCloudflareProvider("test-cf-token", "", ts.URL, ts.Client())
	zones, err := p.Verify(context.Background())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(zones) != 1 || zones[0].Name != "example.com" {
		t.Fatalf("unexpected zones: %+v", zones)
	}

	if err := p.Present(context.Background(), "_acme-challenge.sub.example.com.", "txt-val-1"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if err := p.CleanUp(context.Background(), "_acme-challenge.sub.example.com.", "txt-val-1"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if createdRec != "_acme-challenge.sub.example.com=txt-val-1" {
		t.Fatalf("unexpected created TXT: %q", createdRec)
	}
	if !deletedRec {
		t.Fatalf("expected TXT record to be deleted")
	}
}

func TestRenewSchedulerAndBackoff(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	now := time.Now().UTC().Truncate(time.Second)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	var (
		renewCalls int
		failRenew  = true
		notified   []int64
	)
	svc := NewService(st, t.TempDir(), nil,
		WithMasterKey([]byte("0123456789abcdef0123456789abcdef")),
		WithNow(getNow),
		WithOnNodesChanged(func(ids []int64) { notified = append(notified, ids...) }),
		WithRenewFunc(func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error) {
			renewCalls++
			if failRenew {
				return ACMEIssueResult{}, errors.New("simulated acme outage")
			}
			certPEM, keyPEM, meta, err := GenerateSelfSigned(c.Domains, 90)
			if err != nil {
				return ACMEIssueResult{}, err
			}
			return ACMEIssueResult{CertPEM: certPEM, KeyPEM: keyPEM, Meta: meta}, nil
		}),
	)

	// Create node + inbound referencing cert
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "1.2.3.4", TokenHash: "h1"})
	if err != nil {
		t.Fatal(err)
	}

	// Cert expiring in 20 days (< 30 days threshold)
	certPEM, keyPEM, meta, err := GenerateSelfSigned([]string{"renew.test"}, 20)
	if err != nil {
		t.Fatal(err)
	}
	encKey, _ := svc.EncryptKey([]byte(keyPEM))
	c, err := st.CreateCertificate(ctx, store.Certificate{
		Name: "renew-cert", Domains: meta.Domains, Source: "acme",
		CertPEM: certPEM, KeyPEMEnc: encKey, NotBefore: meta.NotBefore, NotAfter: meta.NotAfter,
		Issuer: meta.Issuer, FingerprintSHA256: meta.FingerprintSHA256,
		AutoRenew: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "tr1", Protocol: "trojan", Listen: "::", Port: 443,
		SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"tls","cert_id":1}}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Attempt 1 fails -> backoff 1h
	svc.CheckRenewals(ctx)
	if renewCalls != 1 {
		t.Fatalf("expected 1 renew call, got %d", renewCalls)
	}
	got, _ := st.GetCertificate(ctx, c.ID)
	if got.RenewFailures != 1 || got.NextRenewAt != now.Add(1*time.Hour).Unix() {
		t.Fatalf("unexpected backoff after 1st fail: failures=%d next=%d want=%d", got.RenewFailures, got.NextRenewAt, now.Add(1*time.Hour).Unix())
	}

	// 30 min later -> still in backoff, skipped
	advance(30 * time.Minute)
	svc.CheckRenewals(ctx)
	if renewCalls != 1 {
		t.Fatalf("expected skip during backoff, got %d calls", renewCalls)
	}

	// 31 min later -> 2nd fail -> backoff 2h
	advance(31 * time.Minute)
	svc.CheckRenewals(ctx)
	if renewCalls != 2 {
		t.Fatalf("expected 2nd call after backoff, got %d", renewCalls)
	}
	got, _ = st.GetCertificate(ctx, c.ID)
	if got.RenewFailures != 2 || got.NextRenewAt != getNow().Add(2*time.Hour).Unix() {
		t.Fatalf("unexpected backoff after 2nd fail: failures=%d", got.RenewFailures)
	}

	// Verify computeBackoff cap at 24h
	if impl.ComputeBackoff(10) != 24*time.Hour {
		t.Fatalf("expected backoff capped at 24h, got %v", impl.ComputeBackoff(10))
	}

	// Now allow renewal to succeed after 2h
	failRenew = false
	advance(2*time.Hour + time.Minute)
	svc.CheckRenewals(ctx)
	if renewCalls != 3 {
		t.Fatalf("expected 3rd call, got %d", renewCalls)
	}
	got, _ = st.GetCertificate(ctx, c.ID)
	if got.RenewFailures != 0 || got.FingerprintSHA256 == c.FingerprintSHA256 {
		t.Fatalf("expected renewed cert with reset failures and new fingerprint")
	}
	if len(notified) != 1 || notified[0] != node.ID {
		t.Fatalf("expected node %d notified, got %v", node.ID, notified)
	}
}

func TestConcurrentRenewMutex(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	blockCh := make(chan struct{})
	startedCh := make(chan struct{})
	svc := NewService(st, t.TempDir(), nil,
		WithMasterKey([]byte("0123456789abcdef0123456789abcdef")),
		WithRenewFunc(func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error) {
			close(startedCh)
			<-blockCh
			certPEM, keyPEM, meta, err := GenerateSelfSigned(c.Domains, 90)
			return ACMEIssueResult{CertPEM: certPEM, KeyPEM: keyPEM, Meta: meta}, err
		}),
	)

	certPEM, keyPEM, meta, _ := GenerateSelfSigned([]string{"busy.test"}, 20)
	encKey, _ := svc.EncryptKey([]byte(keyPEM))
	c, err := st.CreateCertificate(ctx, store.Certificate{
		Name: "busy-cert", Domains: meta.Domains, Source: "acme",
		CertPEM: certPEM, KeyPEMEnc: encKey, NotBefore: meta.NotBefore, NotAfter: meta.NotAfter,
		Issuer: meta.Issuer, FingerprintSHA256: meta.FingerprintSHA256, AutoRenew: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	task1, err := svc.StartRenew(ctx, c.ID, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("StartRenew 1: %v", err)
	}
	<-startedCh

	// Concurrent renew on same cert must return ErrCertBusy
	if _, err := svc.StartRenew(ctx, c.ID, "admin", "127.0.0.1"); !errors.Is(err, ErrCertBusy) {
		t.Fatalf("expected ErrCertBusy, got %v", err)
	}

	close(blockCh)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tk, ok := svc.GetTask(task1.ID)
		if ok && tk.Status == TaskSucceeded {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task did not reach succeeded state")
}
