package updatecheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

type captureEmitter struct {
	mu     sync.Mutex
	events []alerts.Event
}

func (c *captureEmitter) Emit(_ context.Context, ev alerts.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *captureEmitter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

func TestUpdateCheckFiltersMasterReleasesAlertsOnceAndIgnores(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "upd.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	emitter := &captureEmitter{}
	alerts.SetDefault(emitter)
	t.Cleanup(func() { alerts.SetDefault(nil) })

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"tag_name":     "agent-v9.9.9",
				"body":         "agent release should be ignored",
				"html_url":     "https://github.com/dingding229/ZProxy/releases/tag/agent-v9.9.9",
				"draft":        false,
				"prerelease":   false,
				"published_at": "2026-12-10T10:00:00Z",
			},
			{
				"tag_name":     "master-v0.0.16",
				"body":         "draft should be skipped",
				"html_url":     "https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.16",
				"draft":        true,
				"prerelease":   false,
				"published_at": "2026-12-10T11:00:00Z",
			},
			{
				"tag_name":     "master-v0.0.15",
				"body":         "### 主控\n- 新增 UPD1",
				"html_url":     "https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.15",
				"draft":        false,
				"prerelease":   false,
				"published_at": "2026-12-10T12:00:00Z",
			},
			{
				"tag_name":     "master-v0.0.14",
				"body":         "older release",
				"html_url":     "https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.14",
				"draft":        false,
				"prerelease":   false,
				"published_at": "2026-12-09T12:00:00Z",
			},
		})
	}))
	defer ts.Close()

	svc := New(st, nil,
		WithCurrentVersion("0.0.14"),
		WithReleasesAPI(ts.URL),
		WithManualCooldown(0),
	)

	status, err := svc.CheckNow(ctx)
	if err != nil {
		t.Fatalf("CheckNow 1: %v", err)
	}
	if !status.HasUpdate || status.LatestVersion != "0.0.15" || status.CurrentVersion != "0.0.14" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if status.Summary != "### 主控\n- 新增 UPD1" || status.ReleaseURL == "" || status.LastCheckedAt == 0 {
		t.Fatalf("missing summary/url/lastChecked: %+v", status)
	}
	if emitter.count() != 1 {
		t.Fatalf("expected 1 alert emitted, got %d", emitter.count())
	}

	// Second check for same version must NOT emit another alert
	if _, err := svc.CheckNow(ctx); err != nil {
		t.Fatalf("CheckNow 2: %v", err)
	}
	if emitter.count() != 1 {
		t.Fatalf("expected alert to be emitted only once per version, got %d", emitter.count())
	}

	// Ignore version
	if err := svc.SetIgnoredVersion(ctx, "0.0.15"); err != nil {
		t.Fatalf("SetIgnoredVersion: %v", err)
	}
	st2 := svc.Status(ctx)
	if !st2.Ignored || st2.IgnoredVersion != "0.0.15" {
		t.Fatalf("expected ignored=true, got %+v", st2)
	}
}

func TestUpdateCheckRateLimitAndConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError) // failure should not error CheckNow
	}))
	defer ts.Close()

	svc := New(nil, nil,
		WithCurrentVersion("0.0.14"),
		WithReleasesAPI(ts.URL),
		WithManualCooldown(time.Minute),
	)

	if _, err := svc.CheckNow(ctx); err != nil {
		t.Fatalf("first CheckNow should swallow upstream failure: %v", err)
	}
	if _, err := svc.CheckNow(ctx); err != ErrRateLimited {
		t.Fatalf("second immediate CheckNow = %v, want ErrRateLimited", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = svc.Status(ctx)
		}()
	}
	wg.Wait()
}

func TestSanitizeReleaseURL(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		apiURL string
		want   string
	}{
		{
			name:   "valid https github.com",
			raw:    "https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.15",
			apiURL: DefaultReleasesAPI,
			want:   "https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.15",
		},
		{
			name:   "reject javascript scheme",
			raw:    "javascript:alert(1)",
			apiURL: DefaultReleasesAPI,
			want:   "",
		},
		{
			name:   "reject http github.com on default api",
			raw:    "http://github.com/dingding229/ZProxy/releases/tag/master-v0.0.15",
			apiURL: DefaultReleasesAPI,
			want:   "",
		},
		{
			name:   "reject unrelated https host",
			raw:    "https://evil.example.com/phish",
			apiURL: DefaultReleasesAPI,
			want:   "",
		},
		{
			name:   "allow same host on custom test api",
			raw:    "http://127.0.0.1:8000/releases/master-v0.0.15",
			apiURL: "http://127.0.0.1:8000/releases.json",
			want:   "http://127.0.0.1:8000/releases/master-v0.0.15",
		},
		{
			name:   "reject different host on custom test api",
			raw:    "https://evil.example.com/releases",
			apiURL: "http://127.0.0.1:8000/releases.json",
			want:   "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeReleaseURL(tc.raw, tc.apiURL); got != tc.want {
				t.Errorf("sanitizeReleaseURL(%q, %q) = %q, want %q", tc.raw, tc.apiURL, got, tc.want)
			}
		})
	}
}
