package xray

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"zproxy/internal/core"
)

// TestCORE10_LinkConnCloseReleasesBuffers 验证 linkConn.Close 与 linkPacketConn.Close
// 释放并清空残留 MultiBuffer。
func TestCORE10_LinkConnCloseReleasesBuffers(t *testing.T) {
	r, w := pipe.New()
	lc := newLinkConn(&transport.Link{Reader: r, Writer: w}, nil, nil, nil)
	b1 := buf.New()
	_, _ = b1.Write([]byte("abc"))
	lc.readBuf = buf.MultiBuffer{b1}
	if err := lc.Close(); err != nil {
		t.Fatalf("linkConn.Close: %v", err)
	}
	lc.readMu.Lock()
	rem := len(lc.readBuf)
	lc.readMu.Unlock()
	if rem != 0 {
		t.Fatalf("CORE-10: expected linkConn.readBuf to be cleared on Close, got %d", rem)
	}

	r2, w2 := pipe.New()
	lpc := newLinkPacketConn(&transport.Link{Reader: r2, Writer: w2}, nil, core.Destination{})
	b2 := buf.New()
	_, _ = b2.Write([]byte("xyz"))
	lpc.pending = buf.MultiBuffer{b2}
	if err := lpc.Close(); err != nil {
		t.Fatalf("linkPacketConn.Close: %v", err)
	}
	lpc.readMu.Lock()
	rem2 := len(lpc.pending)
	lpc.readMu.Unlock()
	if rem2 != 0 {
		t.Fatalf("CORE-10: expected linkPacketConn.pending to be cleared on Close, got %d", rem2)
	}
}
