package server

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"zproxy/internal/wire"
)

func TestProdFixConnSingleflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g connRequestGroup
		var scans atomic.Int32
		ready := make(chan struct{})
		rpc := func(ctx context.Context) (wire.Envelope, error) {
			scans.Add(1)
			select {
			case <-ctx.Done():
				return wire.Envelope{}, ctx.Err()
			case <-ready:
				return wire.Envelope{ID: "demo"}, nil
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			if _, err := g.request(ctx, 1, rpc); err != context.Canceled {
				t.Error("wrong cancellation")
			}
		}()
		synctest.Wait()
		for range 8 {
			go func() {
				if v, err := g.request(t.Context(), 1, rpc); err != nil || v.ID != "demo" {
					t.Error("follower cancelled")
				}
			}()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(ready)
		synctest.Wait()
		if scans.Load() != 1 || len(g.active) != 0 {
			t.Fatal("did not collapse concurrent requests")
		}
	})
}
