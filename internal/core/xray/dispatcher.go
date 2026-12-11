package xray

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"

	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"zproxy/internal/core"
)

const pipeSizeLimit = 64 * 1024

// Dispatcher implements Xray's routing.Dispatcher feature and hands every
// inbound TCP/UDP stream back to ZProxy's core.Handler (Router).
type Dispatcher struct {
	baseCtx  context.Context
	tag      string
	protocol string
	allowUDP bool
	handler  core.Handler

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

var _ routing.Dispatcher = (*Dispatcher)(nil)

func newDispatcher(baseCtx context.Context, tag, protocol string, allowUDP bool, handler core.Handler) *Dispatcher {
	return &Dispatcher{
		baseCtx:  baseCtx,
		tag:      tag,
		protocol: protocol,
		allowUDP: allowUDP,
		handler:  handler,
	}
}

func (d *Dispatcher) Type() any { return routing.DispatcherType() }
func (d *Dispatcher) Start() error {
	return nil
}
func (d *Dispatcher) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return nil
}

// Wait blocks until all goroutines spawned by Dispatch/DispatchLink have exited.
func (d *Dispatcher) Wait() {
	_ = d.Close()
	d.wg.Wait()
}

// Dispatch is called by Trojan (TCP & UDP), XUDP/Mux, VMess, and Shadowsocks.
func (d *Dispatcher) Dispatch(ctx context.Context, dest xraynet.Destination) (*transport.Link, error) {
	meta, localAddr, remoteAddr, err := d.extractMetadata(ctx, dest)
	if err != nil {
		return nil, err
	}

	uplinkReader, uplinkWriter := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	downlinkReader, downlinkWriter := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))

	inboundLink := &transport.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}
	outboundLink := &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, fmt.Errorf("xray dispatcher %s: closed", d.tag)
	}
	d.wg.Add(1)
	d.mu.Unlock()

	go func() {
		defer d.wg.Done()
		switch dest.Network {
		case xraynet.Network_UDP:
			pc := newLinkPacketConn(outboundLink, nil, meta.Destination)
			stop := context.AfterFunc(d.baseCtx, func() { _ = pc.Close() })
			defer stop()
			d.handler.HandlePacket(d.baseCtx, meta, pc)
		default:
			conn := newLinkConn(outboundLink, nil, localAddr, remoteAddr)
			stop := context.AfterFunc(d.baseCtx, func() { _ = conn.Close() })
			defer stop()
			d.handler.HandleTCP(d.baseCtx, meta, conn)
		}
	}()

	return inboundLink, nil
}

// DispatchLink is called directly by VLESS inbound (TCP, Vision, and raw UDP).
// It blocks until the connection finishes.
func (d *Dispatcher) DispatchLink(ctx context.Context, dest xraynet.Destination, link *transport.Link) error {
	meta, localAddr, remoteAddr, err := d.extractMetadata(ctx, dest)
	if err != nil {
		return err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return fmt.Errorf("xray dispatcher %s: closed", d.tag)
	}
	d.wg.Add(1)
	d.mu.Unlock()
	defer d.wg.Done()

	inb := session.InboundFromContext(ctx)
	var underlying = inb.Conn

	// Combine inbound ctx and baseCtx cancellation so Inbound.Close() tears down
	// active DispatchLink sessions immediately.
	hCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.baseCtx, cancel)
	defer stop()

	switch dest.Network {
	case xraynet.Network_UDP:
		pc := newLinkPacketConn(link, underlying, meta.Destination)
		stopClose := context.AfterFunc(hCtx, func() { _ = pc.Close() })
		defer stopClose()
		d.handler.HandlePacket(hCtx, meta, pc)
	default:
		conn := newLinkConn(link, underlying, localAddr, remoteAddr)
		stopClose := context.AfterFunc(hCtx, func() { _ = conn.Close() })
		defer stopClose()
		d.handler.HandleTCP(hCtx, meta, conn)
	}
	return nil
}

func (d *Dispatcher) extractMetadata(ctx context.Context, dest xraynet.Destination) (core.Metadata, net.Addr, net.Addr, error) {
	if dest.Network == xraynet.Network_UDP && !d.allowUDP {
		return core.Metadata{}, nil, nil, fmt.Errorf("xray dispatcher: udp disabled on inbound %s", d.tag)
	}
	inb := session.InboundFromContext(ctx)
	if inb == nil || inb.User == nil {
		return core.Metadata{}, nil, nil, fmt.Errorf("xray dispatcher: missing authenticated user in session")
	}
	userID, err := strconv.ParseInt(inb.User.Email, 10, 64)
	if err != nil || userID <= 0 {
		return core.Metadata{}, nil, nil, fmt.Errorf("xray dispatcher: invalid user email %q: %w", inb.User.Email, err)
	}
	coreDst, ok := fromXrayDestination(dest)
	if !ok {
		return core.Metadata{}, nil, nil, fmt.Errorf("xray dispatcher: invalid destination %v", dest)
	}
	network := "tcp"
	if dest.Network == xraynet.Network_UDP {
		network = "udp"
	}
	meta := core.Metadata{
		Inbound:     d.tag,
		Protocol:    d.protocol,
		UserID:      userID,
		Network:     network,
		Source:      xrayDestToAddrPort(inb.Source),
		Destination: coreDst,
	}
	return meta, xrayDestToTCPAddr(inb.Local), xrayDestToTCPAddr(inb.Source), nil
}
