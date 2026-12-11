package xout

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// TestL08_LinkConnDeadlines 验证 SetReadDeadline(past) 能及时打断阻塞 Read，且 SetWriteDeadline(past) 返回超时。
func TestL08_LinkConnDeadlines(t *testing.T) {
	r, w := pipe.New()
	defer w.Close()
	c := newLinkConn(&transport.Link{Reader: r, Writer: w}, func() {}, "127.0.0.1:443")
	defer c.Close()

	// 1. SetWriteDeadline(past) 立即返回超时错误
	_ = c.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := c.Write([]byte("hello")); !os.IsTimeout(err) {
		t.Fatalf("expected timeout error on expired write deadline, got %v", err)
	}
	_ = c.SetWriteDeadline(time.Time{})

	// 2. 阻塞中的 Read 被并发 SetReadDeadline(past) 迅速打断
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := c.Read(buf)
		errCh <- err
	}()
	time.Sleep(30 * time.Millisecond)
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))

	select {
	case err := <-errCh:
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("expected net.Error timeout after SetReadDeadline(past), got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("blocked Read was not interrupted promptly by SetReadDeadline(past) (L08)")
	}
}
