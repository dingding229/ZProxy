package manager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

func TestLeaseRenewDueOnClockRollback(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	renewDur := 5 * time.Minute

	// 正常未到续租时间：不应续租
	if leaseRenewDue(now, now.Add(-2*time.Minute).Unix(), renewDur) {
		t.Fatalf("should not renew before renewDur")
	}
	// 正常到达续租时间：应续租
	if !leaseRenewDue(now, now.Add(-5*time.Minute).Unix(), renewDur) {
		t.Fatalf("should renew at renewDur")
	}
	// 墙钟回拨（last > now）：必须立即续租，防止内核单调租约静默过期
	if !leaseRenewDue(now, now.Add(15*time.Minute).Unix(), renewDur) {
		t.Fatalf("should renew immediately when wall clock rolled back")
	}
}

func TestManagerApplyAndCloseNoWGRace(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for i := 0; i < 20; i++ {
		m := New(t.TempDir(), log)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			m.Apply(context.Background(), wire.ConfigApply{Revision: 1})
		}()
		go func() {
			defer wg.Done()
			m.Close()
		}()
		wg.Wait()
	}
}

type fakePreparerInbound struct {
	tag      string
	prepared atomic.Bool
	closed   atomic.Bool
	killed   atomic.Int32
}

func (f *fakePreparerInbound) Tag() string                                     { return f.tag }
func (f *fakePreparerInbound) Start(context.Context) error                     { return nil }
func (f *fakePreparerInbound) UpdateUsers([]core.User) error                   { return nil }
func (f *fakePreparerInbound) Close() error                                    { f.closed.Store(true); return nil }
func (f *fakePreparerInbound) PrepareSwitchover() error                        { f.prepared.Store(true); return nil }
func (f *fakePreparerInbound) KillByIP(func(netip.Addr) bool)                  { f.killed.Add(1) }

func TestPrepareSwitchoverRetainsDrainingInboundForCloseAndKillByIP(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(t.TempDir(), log)
	fb := &fakePreparerInbound{tag: "stls-1"}
	m.mu.Lock()
	m.inbounds["stls-1"] = &managedInbound{inbound: fb}
	m.mu.Unlock()

	m.PrepareSwitchover()
	if !fb.prepared.Load() {
		t.Fatalf("expected PrepareSwitchover called on preparer inbound")
	}
	if fb.closed.Load() {
		t.Fatalf("preparer inbound should remain open during drain")
	}

	// KillByIP 必须仍能触达 draining 中的入站
	m.killBlockedConnections()
	if fb.killed.Load() == 0 {
		t.Fatalf("expected KillByIP to reach draining inbound")
	}

	// Close 必须关闭 draining 中的入站，不留孤儿
	m.Close()
	if !fb.closed.Load() {
		t.Fatalf("expected draining inbound closed on Manager.Close()")
	}
}

func genSelfSignedPEM(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestPrepareDecoyInboundsIsolatesSingleInvalidSite(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(t.TempDir(), log)
	defer m.Close()

	certPEM, keyPEM := genSelfSignedPEM(t)
	goodSettings, _ := json.Marshal(wire.VLESSSettings{
		Security: wire.SecuritySettings{
			Type: "reality",
			Reality: &wire.RealitySettings{
				ServerNames: []string{"good.example.com"},
				SelfCertPEM: certPEM,
				SelfKeyPEM:  keyPEM,
				DecoyMode:   "default",
			},
		},
	})
	badSettings, _ := json.Marshal(wire.VLESSSettings{
		Security: wire.SecuritySettings{
			Type: "reality",
			Reality: &wire.RealitySettings{
				ServerNames: []string{"bad.example.com"},
				SelfCertPEM: "NOT-A-VALID-CERT",
				SelfKeyPEM:  "NOT-A-VALID-KEY",
				DecoyMode:   "default",
			},
		},
	})

	in := []wire.InboundSpec{
		{Tag: "good-reality", Protocol: wire.ProtoVLESS, Port: 14443, Settings: goodSettings},
		{Tag: "bad-reality", Protocol: wire.ProtoVLESS, Port: 14444, Settings: badSettings},
	}

	filtered, errs := m.prepareDecoyInbounds(in)
	if len(errs) != 1 || errs[0].Tag != "bad-reality" {
		t.Fatalf("expected only bad-reality error, got %+v", errs)
	}
	if len(filtered) != 1 || filtered[0].Tag != "good-reality" {
		t.Fatalf("expected good-reality preserved, got %+v", filtered)
	}
}
