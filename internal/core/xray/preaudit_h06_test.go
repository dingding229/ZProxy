package xray

import (
	"context"
	"net"
	"testing"
	"time"

	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"zproxy/internal/core"
)

type blockingReadHandler struct {
	started chan struct{}
}

func (h *blockingReadHandler) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	close(h.started)
	buf := make([]byte, 64)
	_, _ = conn.Read(buf)
}

func (h *blockingReadHandler) HandlePacket(ctx context.Context, meta core.Metadata, pc core.PacketConn) {
	close(h.started)
	buf := make([]byte, 64)
	_, _, _ = pc.ReadPacket(buf)
}

// TestH06_DispatchLinkCancelsBlockedHandlerOnBaseCtxCancel 验证 DispatchLink 在 baseCtx 取消时会主动关闭 pc/conn，
// 避免阻塞在 ReadPacket/Read 的 handler 协程永久卡死。
func TestH06_DispatchLinkCancelsBlockedHandlerOnBaseCtxCancel(t *testing.T) {
	for _, network := range []xraynet.Network{xraynet.Network_UDP, xraynet.Network_TCP} {
		name := "tcp"
		if network == xraynet.Network_UDP {
			name = "udp"
		}
		t.Run(name, func(t *testing.T) {
			baseCtx, baseCancel := context.WithCancel(context.Background())
			defer baseCancel()

			h := &blockingReadHandler{started: make(chan struct{})}
			d := newDispatcher(baseCtx, "vless-test", "vless", true, h)

			r, w := pipe.New()
			defer w.Close()
			link := &transport.Link{Reader: r, Writer: w}

			inbCtx := session.ContextWithInbound(context.Background(), &session.Inbound{
				Source: xraynet.TCPDestination(xraynet.LocalHostIP, 12345),
				User:   &protocol.MemoryUser{Email: "1"},
			})
			dest := xraynet.Destination{
				Network: network,
				Address: xraynet.LocalHostIP,
				Port:    443,
			}

			done := make(chan error, 1)
			go func() {
				done <- d.DispatchLink(inbCtx, dest, link)
			}()

			select {
			case <-h.started:
			case <-time.After(2 * time.Second):
				t.Fatalf("handler did not start")
			}

			// 取消 baseCtx（模拟 Inbound.Close()），DispatchLink 必须主动关闭 pc/conn 并迅速返回。
			baseCancel()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("DispatchLink returned error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("DispatchLink hung after baseCtx cancellation (H06)")
			}
		})
	}
}
