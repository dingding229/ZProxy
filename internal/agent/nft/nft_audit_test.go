package nft

import (
	"context"
	"strings"
	"testing"
)

func TestDeletePortCountersPreservesRemainingPortRules(t *testing.T) {
	r := &fakeRunner{}
	m := NewWithRunner(r, nil)
	ctx := context.Background()

	err := m.EnsurePortRules(ctx, []PortRule{
		{Port: 21001, RateUpBps: 100000, RateDownBps: 200000, MaxConns: 10},
		{Port: 21002, RateUpBps: 500000, RateDownBps: 600000, MaxConns: 25},
	})
	if err != nil {
		t.Fatalf("EnsurePortRules: %v", err)
	}
	if err := m.DeletePortCounters(ctx, []int{21001}); err != nil {
		t.Fatalf("DeletePortCounters: %v", err)
	}
	if len(r.calls) != 2 {
		t.Fatalf("expected 2 nft calls, got %d", len(r.calls))
	}
	s2 := r.calls[1].stdin
	if !strings.Contains(s2, "limit rate over 500000 bytes/second") ||
		!strings.Contains(s2, "limit rate over 600000 bytes/second") ||
		!strings.Contains(s2, "ct count over 25") {
		t.Fatalf("DeletePortCounters lost rate/conn rules on surviving port 21002:\n%s", s2)
	}
}
