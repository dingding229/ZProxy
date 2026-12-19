package ops_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	. "zproxy/internal/master/mod/ops"
)

type errRoundTripper struct{ err error }

func (e errRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errors.New("Post \"" + req.URL.String() + "\": " + e.err.Error())
}

func TestFXE_E18_SendWebhookRedactsPathSecrets(t *testing.T) {
	svc, _, _ := newTestService(t, WithHTTPClient(&http.Client{Transport: errRoundTripper{err: errors.New("dial tcp: connection refused")}}))
	webhookURL := "https://discord.com/api/webhooks/123456789/SUPER_SECRET_WEBHOOK_TOKEN_XYZ"
	err := SendWebhookForTest(svc, context.Background(), WebhookConfig{URL: webhookURL}, "hmac-secret-999", []byte(`{"ok":1}`))
	if err == nil {
		t.Fatal("expected error from failing transport")
	}
	msg := err.Error()
	if strings.Contains(msg, "SUPER_SECRET_WEBHOOK_TOKEN_XYZ") || strings.Contains(msg, "hmac-secret-999") {
		t.Fatalf("E-18: webhook error leaked secret: %s", msg)
	}
	if !strings.Contains(msg, "https://discord.com/***") {
		t.Fatalf("E-18: expected redacted host in error, got: %s", msg)
	}
}
