package config

import (
	"net/netip"
	"sync"
	"testing"
)

func TestTrustedProxiesConcurrentUpdateAndRead(t *testing.T) {
	cfg := Default()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if j%2 == 0 {
					_ = cfg.UpdateTrustedProxies([]string{"10.0.0.0/8"}, true)
				} else {
					_ = cfg.UpdateTrustedProxies([]string{"192.168.0.0/16"}, false)
				}
				_ = cfg.IsTrustedProxy(netip.MustParseAddr("10.1.2.3"))
				_ = cfg.DetectedTrustedProxies()
			}
		}(i)
	}
	wg.Wait()
}
