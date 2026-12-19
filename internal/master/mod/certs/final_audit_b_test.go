package certs_test

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
	. "zproxy/internal/master/certs"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

type captureAlertEmitter struct {
	mu     sync.Mutex
	events []alerts.Event
	ctxErr []error
}

func (e *captureAlertEmitter) Emit(ctx context.Context, ev alerts.Event) {
	e.mu.Lock()
	e.events = append(e.events, ev)
	e.ctxErr = append(e.ctxErr, ctx.Err())
	e.mu.Unlock()
}

func TestBM09_RenewCertSyncExpiredCtxStillEmitsAlert(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	leafPEM, _, keyPEM := makeLeafAndCA(t, []string{"renew.example.com"}, now.Add(-60*24*time.Hour), now.Add(5*24*time.Hour))

	svc := NewService(st, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithRenewFunc(func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error) {
			return ACMEIssueResult{}, context.DeadlineExceeded
		}),
	)
	encKey, err := svc.EncryptKey([]byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := st.CreateCertificate(context.Background(), store.Certificate{
		Name:      "renew-timeout-cert",
		Source:    "acme",
		Domains:   []string{"renew.example.com"},
		CertPEM:   leafPEM,
		KeyPEMEnc: encKey,
		NotBefore: now.Add(-60 * 24 * time.Hour).Unix(),
		NotAfter:  now.Add(5 * 24 * time.Hour).Unix(),
		AutoRenew: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	spy := &captureAlertEmitter{}
	alerts.SetDefault(spy)
	defer alerts.SetDefault(nil)

	expiredCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := svc.RenewCertSync(expiredCtx, cert, func(string) {}, "system", ""); err == nil {
		t.Fatal("expected renewCertSync error")
	}

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.events) != 1 || spy.events[0].Type != alerts.EventCertRenewFailed {
		t.Fatalf("expected 1 cert_renew_failed alert, got %+v", spy.events)
	}
	if spy.ctxErr[0] != nil {
		t.Fatalf("expected live ctx for alerts.Emit, got ctx.Err()=%v", spy.ctxErr[0])
	}
}

func TestBL03_CheckRenewalsReleasesBusyCertOnPanic(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	leafPEM, _, keyPEM := makeLeafAndCA(t, []string{"panic.example.com"}, now.Add(-60*24*time.Hour), now.Add(5*24*time.Hour))

	svc := NewService(st, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithRenewFunc(func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error) {
			panic("simulated renew panic")
		}),
	)
	encKey, err := svc.EncryptKey([]byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := st.CreateCertificate(context.Background(), store.Certificate{
		Name:      "panic-cert",
		Source:    "acme",
		Domains:   []string{"panic.example.com"},
		CertPEM:   leafPEM,
		KeyPEMEnc: encKey,
		NotBefore: now.Add(-60 * 24 * time.Hour).Unix(),
		NotAfter:  now.Add(5 * 24 * time.Hour).Unix(),
		AutoRenew: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		svc.CheckRenewals(context.Background())
	}()
	if !panicked {
		t.Fatal("expected CheckRenewals to panic")
	}

	stillBusy := svc.Busy(cert.ID)
	if stillBusy {
		t.Fatalf("expected busyCerts[%d] to be released after panic", cert.ID)
	}
}
