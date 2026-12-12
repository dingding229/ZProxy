package logx

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestFXE_E03_RedactBasicAuthAndMultiCookieAndCredURL(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		forbidden []string
	}{
		{
			name:      "http basic auth",
			in:        "Authorization: Basic dXNlcjpzZWNyZXRwYXNz",
			forbidden: []string{"dXNlcjpzZWNyZXRwYXNz"},
		},
		{
			name:      "multi cookie header",
			in:        "Cookie: lang=zh; zproxy_session=supersecretcookie999; theme=dark",
			forbidden: []string{"supersecretcookie999", "zproxy_session=supersecretcookie999"},
		},
		{
			name:      "set-cookie header",
			in:        "Set-Cookie: zproxy_session=tok123456; Path=/; HttpOnly",
			forbidden: []string{"tok123456"},
		},
		{
			name:      "url with embedded user:pass and query token",
			in:        `Get "https://admin:s3cr3tP@ss@proxy.example.com:8443/dl/bin?token=abc999&X-Amz-Signature=deadbeef": EOF`,
			forbidden: []string{"s3cr3tP@ss", "abc999", "deadbeef"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactString(tc.in)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("RedactString leaked %q: got %q", bad, got)
				}
			}
		})
	}
}

func TestFXE_RateLimiterWindowAndBoundedKeys(t *testing.T) {
	cur := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(time.Minute, 2)
	rl.now = func() time.Time { return cur }

	ok, sup := rl.Allow("k1")
	if !ok || sup != 0 {
		t.Fatalf("first allow: ok=%v sup=%d", ok, sup)
	}
	ok, sup = rl.Allow("k1")
	if ok || sup != 0 {
		t.Fatalf("second within window should be suppressed: ok=%v sup=%d", ok, sup)
	}
	ok, _ = rl.Allow("k1")
	if ok {
		t.Fatalf("third within window should be suppressed")
	}

	cur = cur.Add(time.Minute)
	ok, sup = rl.Allow("k1")
	if !ok || sup != 2 {
		t.Fatalf("next window should allow with suppressed=2, got ok=%v sup=%d", ok, sup)
	}

	// 超过 maxKeys 时不无限扩容
	rl.Allow("k2")
	rl.Allow("k3")
	rl.Allow("k4")
	if len(rl.entries) > 3 { // maxKeys(2) + _overflow(1)
		t.Fatalf("expected bounded entries, got %d", len(rl.entries))
	}
}

func TestR4_L02_SanitizeErrorAndLogOutput(t *testing.T) {
	raw := `Get "https://fakeuser:PLACEHOLDER_PASS_999@dl.example.test/bin?custom_q=PLACEHOLDER_QUERY_888&token=PLACEHOLDER_TOK_777": ` + strings.Repeat("x", 800)
	got := SanitizeError("upgrade_download", raw, 256)
	if !strings.HasPrefix(got, "[upgrade_download] ") {
		t.Fatalf("L02: expected category prefix, got %q", got)
	}
	if len(got) > 256 {
		t.Fatalf("L02: expected length <= 256, got %d", len(got))
	}
	for _, secret := range []string{"PLACEHOLDER_PASS_999", "PLACEHOLDER_QUERY_888", "PLACEHOLDER_TOK_777", "fakeuser"} {
		if strings.Contains(got, secret) {
			t.Fatalf("L02: SanitizeError leaked %q in %q", secret, got)
		}
	}

	var buf bytes.Buffer
	logger := NewWithWriter(Config{Level: "info", Format: FormatJSON}, &buf)
	logger.Error("download failed", "detail", got)
	out := buf.String()
	for _, secret := range []string{"PLACEHOLDER_PASS_999", "PLACEHOLDER_QUERY_888", "PLACEHOLDER_TOK_777"} {
		if strings.Contains(out, secret) {
			t.Fatalf("L02: log output leaked %q: %s", secret, out)
		}
	}
}
