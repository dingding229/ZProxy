package ops_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	. "zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

func TestHarden1AdminFailureThreshold(t *testing.T) {
	s, _, _ := newTestService(t)
	var sent atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	enabled := true
	_, err := s.CreateChannel(t.Context(), ChannelInput{
		Name: "Demo", Type: store.AlertChannelWebhook, Enabled: &enabled,
		Config: json.RawMessage(`{"url":"` + ts.URL + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.9"
	for _, reason := range []string{"rate_limited", "account_locked"} {
		s.RecordAdminLoginFailure(t.Context(), "Demo", ip, reason)
	}
	if len(s.LoginCountersForTest()) != 0 {
		t.Fatal("blocked requests allocated failure counters")
	}
	for range 4 {
		s.RecordAdminLoginFailure(t.Context(), "Demo", ip, "invalid_credentials")
	}
	s.RecordAdminLoginFailure(t.Context(), "Demo", "192.0.2.10", "invalid_credentials")
	key := sha256.Sum256([]byte("Demo|" + ip))
	if len(s.LoginCountersForTest()[key]) != 4 || sent.Load() != 0 {
		t.Fatal("incorrect per-IP count or premature alert")
	}
	s.RecordAdminLoginFailure(t.Context(), "Demo", ip, "invalid_credentials")
	if len(s.LoginCountersForTest()[key]) != 5 || sent.Load() != 1 {
		t.Fatal("expected one alert on fifth failure")
	}
}
