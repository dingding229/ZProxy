package direct

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"zproxy/internal/core"
)

func TestUpdateConfigAndDialTCP_Race_AGT15(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ob := New(Config{BlockPrivateIP: false})
	addr := ln.Addr().(*net.TCPAddr)
	dst := core.Destination{
		Addr: netip.MustParseAddr("127.0.0.1"),
		Port: uint16(addr.Port),
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			ob.UpdateConfig(Config{BlockPrivateIP: false, DisableIPv6: i%2 == 0})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if c, err := ob.DialTCP(context.Background(), dst); err == nil {
				_ = c.Close()
			}
		}
	}()
	wg.Wait()
}

func TestBuildResolver_SanitizesIPv6AndEmpty_AGT35(t *testing.T) {
	if r := buildResolver([]string{"", "   "}); r != net.DefaultResolver {
		t.Fatalf("expected DefaultResolver for empty servers")
	}
	r := buildResolver([]string{"[2001:4860:4860::8888]", "1.1.1.1:53", ""})
	if r == net.DefaultResolver || r.Dial == nil {
		t.Fatalf("expected custom resolver")
	}
}
