package shadowtls

import (
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestFAC06_IdleRelayMemory 测量 200 条静默 ShadowTLS 转发连接的堆内存占用（HeapInuse/HeapAlloc）。
func TestFAC06_IdleRelayMemory(t *testing.T) {
	const nConns = 200

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	runtime.GC()
	var mBefore runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	var all []net.Conn
	var wg sync.WaitGroup
	for i := 0; i < nConns; i++ {
		c1, c2 := net.Pipe()
		srvAccepted := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			srvAccepted <- c
		}()
		target, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		peer := <-srvAccepted
		all = append(all, c1, c2, target, peer)

		wg.Add(1)
		go func(client, backend net.Conn) {
			defer wg.Done()
			relayBidirectional(client, client, backend, nil)
		}(c1, target)
	}

	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	var mDuring runtime.MemStats
	runtime.ReadMemStats(&mDuring)

	var deltaAlloc int64
	if mDuring.HeapAlloc > mBefore.HeapAlloc {
		deltaAlloc = int64(mDuring.HeapAlloc - mBefore.HeapAlloc)
	}
	t.Logf("FA-C-06: %d idle shadowtls relays: HeapAlloc before=%d KiB during=%d KiB delta=%d KiB (%.1f KiB/conn)",
		nConns, mBefore.HeapAlloc/1024, mDuring.HeapAlloc/1024, deltaAlloc/1024, float64(deltaAlloc)/1024/float64(nConns))

	for _, c := range all {
		_ = c.Close()
	}
	wg.Wait()
}
