package nft

import (
	"context"
	"testing"
)

func TestSyncPortHopsEmptyWithNoNFTDoesNotEnterPending(t *testing.T) {
	r := &fakeRunner{err: ErrUnavailable}
	m := NewWithRunner(r, nil)

	if err := m.SyncPortHops(context.Background(), nil); err != nil {
		t.Fatalf("SyncPortHops(nil) with ErrUnavailable should return nil, got %v", err)
	}
	if m.PortHopReconcilePending() {
		t.Fatalf("expected PortHopReconcilePending=false when no port hops and nft is unavailable")
	}
	// 后续空 SyncPortHops 不应再反复调用 nft
	callsBefore := len(r.calls)
	if err := m.SyncPortHops(context.Background(), nil); err != nil {
		t.Fatalf("second SyncPortHops(nil) failed: %v", err)
	}
	if len(r.calls) != callsBefore {
		t.Fatalf("expected no extra nft calls after reconciled, got %d -> %d", callsBefore, len(r.calls))
	}
}
