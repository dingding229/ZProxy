package xray

import (
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// TestLinkConnLongDeadlineReusesTimerAndSniffStillTimesOut 验证：
// 1. 长空闲超时（>2s，如 TCP 中继 5 分钟截止）多次 Read/SetReadDeadline 复用单个定时器而非每次分配新 Timer。
// 2. 短超时（<=2s，如 50ms 首包嗅探）超时后返回 net.Error timeout 且底层 pipe 仍可继续读取后续数据。
// 3. 过去截止时间立即返回超时错误。
func TestLinkConnLongDeadlineReusesTimerAndSniffStillTimesOut(t *testing.T) {
	r, w := pipe.New()
	defer w.Close()
	c := newLinkConn(&transport.Link{Reader: r, Writer: w}, nil, nil, nil)
	defer c.Close()

	// 1. 短嗅探超时（50ms）：超时后不关闭 pipe
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	tmp := make([]byte, 16)
	_, err := c.Read(tmp)
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout error on 50ms sniff deadline, got %v", err)
	}

	// 2. 清除超时后，pipe 仍可正常写入和读取；设置 5 分钟长截止连续读 50 次只创建 1 个复用定时器
	_ = c.SetReadDeadline(time.Time{})
	go func() {
		for i := 0; i < 50; i++ {
			b := buf.New()
			_, _ = b.Write([]byte("ping"))
			_ = w.WriteMultiBuffer(buf.MultiBuffer{b})
		}
	}()

	var firstTimer *time.Timer
	for i := 0; i < 50; i++ {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Minute))
		n, rerr := c.Read(tmp[:4])
		if rerr != nil || n != 4 {
			t.Fatalf("read %d failed: n=%d err=%v", i, n, rerr)
		}
		c.idleTimerMu.Lock()
		if firstTimer == nil {
			firstTimer = c.idleTimer
		} else if c.idleTimer != firstTimer {
			c.idleTimerMu.Unlock()
			t.Fatalf("expected single reused idleTimer across reads, got new timer on iter %d", i)
		}
		c.idleTimerMu.Unlock()
	}
	if firstTimer == nil {
		t.Fatalf("expected idleTimer to be armed for >2s deadline")
	}

	// 3. 过去截止时间立即返回超时
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := c.Read(tmp); err == nil {
		t.Fatalf("expected timeout on past deadline")
	}

	// 4. 先设长超时（>2s 武装 idleTimer），再改为短超时（<=2s）超时后清除截止时间，pipe 不得被残余 idleTimer 误中断
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = c.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	if _, err := c.Read(tmp); err == nil {
		t.Fatalf("expected timeout on 40ms deadline after long deadline")
	}
	_ = c.SetReadDeadline(time.Time{})
	go func() {
		b := buf.New()
		_, _ = b.Write([]byte("ok"))
		_ = w.WriteMultiBuffer(buf.MultiBuffer{b})
	}()
	n, err := c.Read(tmp[:2])
	if err != nil || n != 2 || string(tmp[:2]) != "ok" {
		t.Fatalf("expected pipe still usable after short timeout + clear deadline, got n=%d data=%q err=%v", n, string(tmp[:n]), err)
	}
}
