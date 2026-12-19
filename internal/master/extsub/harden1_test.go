package extsub

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHarden1LineLimits(t *testing.T) {
	large := strings.Repeat("=", 2<<20)
	body := []byte(large)
	start := time.Now()
	parsed := ParseContentDetailed(body)
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("oversized line took %v", elapsed)
	}
	if parsed.Status != ParseMalformed || len(parsed.Bundle.Skipped) != 1 || parsed.Bundle.Skipped[0].Line != 1 {
		t.Fatal("oversized line must be skipped without clearing existing cache")
	}
	if looksLikePlainProxyText(t.Context(), large) {
		t.Fatal("oversized plain line recognized")
	}
	line := "Demo = http, 192.0.2.7, 8080"
	mixed := "[Proxy]\n" + large + "\n" + line
	for _, got := range []ParseResult{ParseContentDetailed([]byte(mixed)), parseSurgeProxyDetailed(mixed)} {
		if got.Status != ParseOK || len(got.Bundle.Nodes) != 1 || len(got.Bundle.Skipped) != 1 || got.Bundle.Skipped[0].Line != 2 {
			t.Fatal("expected skipped line 2 and one valid proxy")
		}
	}
	if _, _, ok := splitSurgeLine(strings.Repeat("＝", maxSurgeEquals-1) + line); !ok {
		t.Fatal("rejected exactly 64 separators")
	}
	if _, _, ok := splitSurgeLine(strings.Repeat("＝", maxSurgeEquals) + line); ok {
		t.Fatal("accepted more than 64 separators")
	}
}

func TestHarden1CancelBetweenLines(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for idx := range proxyLines(ctx, "Demo A\nDemo B") {
		if idx != 0 {
			t.Fatal("continued after cancellation")
		}
		cancel()
	}
	if _, err := parseContentContext(ctx, []byte("Demo = http, 192.0.2.7, 8080")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
