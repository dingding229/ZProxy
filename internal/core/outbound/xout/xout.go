// Package xout 管理 Agent 共享的最小 Xray-core 出站实例（仅 proxyman/outbound + app/policy），
// 为 node（VLESS/Trojan/VMess/Shadowsocks/SS2022）和 wireguard 出站提供 core.Outbound 拨号器。
package xout

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"

	"zproxy/internal/core"
)

const pipeSizeLimit = 64 * 1024

// Pool 持有整个 Agent 共用的最小 Xray-core 出站 Instance，支持按 handler 热增删。
type Pool struct {
	mu       sync.Mutex
	instance *xraycore.Instance
	om       outbound.Manager
	seq      atomic.Uint64
	closed   bool
}

func NewPool() (*Pool, error) {
	pol := &policy.Config{
		Level: map[uint32]*policy.Policy{
			0: {
				Timeout: &policy.Policy_Timeout{
					Handshake:      &policy.Second{Value: 10},
					ConnectionIdle: &policy.Second{Value: 300},
					UplinkOnly:     &policy.Second{Value: 5},
					DownlinkOnly:   &policy.Second{Value: 5},
				},
			},
		},
	}
	inst, err := xraycore.New(&xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(pol),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("xout: create shared xray instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("xout: start shared xray instance: %w", err)
	}
	om, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || om == nil {
		_ = inst.Close()
		return nil, errors.New("xout: missing outbound.Manager feature")
	}
	return &Pool{
		instance: inst,
		om:       om,
	}, nil
}

func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	inst := p.instance
	p.mu.Unlock()
	if inst != nil {
		return inst.Close()
	}
	return nil
}

// Outbound 表示共享 Pool 中注册的一个 Xray 出站处理器，实现 core.Outbound。
type Outbound struct {
	pool        *Pool
	internalTag string
	handler     outbound.Handler
	isVLESS     bool

	baseCtx   context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once
}

var _ core.Outbound = (*Outbound)(nil)

func (p *Pool) addHandler(tagPrefix string, proxySettings *serial.TypedMessage, streamSettings *internet.StreamConfig, isVLESS bool) (*Outbound, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errors.New("xout: pool is closed")
	}

	internalTag := fmt.Sprintf("%s#%d", tagPrefix, p.seq.Add(1))
	senderSettings := &proxyman.SenderConfig{
		StreamSettings: streamSettings,
	}
	obCfg := &xraycore.OutboundHandlerConfig{
		Tag:            internalTag,
		SenderSettings: serial.ToTypedMessage(senderSettings),
		ProxySettings:  proxySettings,
	}
	h, err := xraycore.CreateObject(p.instance, obCfg)
	if err != nil {
		return nil, fmt.Errorf("xout: create outbound %s: %w", tagPrefix, err)
	}
	oh, ok := h.(outbound.Handler)
	if !ok {
		return nil, fmt.Errorf("xout: created object is not outbound.Handler")
	}
	if err := p.om.AddHandler(context.Background(), oh); err != nil {
		return nil, fmt.Errorf("xout: add handler %s: %w", tagPrefix, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Outbound{
		pool:        p,
		internalTag: internalTag,
		handler:     oh,
		isVLESS:     isVLESS,
		baseCtx:     ctx,
		cancel:      cancel,
	}, nil
}

// Close 取消该出站全部活跃连接、等待协程退出，并从共享 Instance 移除 handler。
func (o *Outbound) Close() error {
	var retErr error
	o.closeOnce.Do(func() {
		o.mu.Lock()
		o.closed = true
		o.mu.Unlock()
		o.cancel()
		o.wg.Wait()
		o.pool.mu.Lock()
		closed := o.pool.closed
		om := o.pool.om
		o.pool.mu.Unlock()
		if !closed && om != nil {
			retErr = om.RemoveHandler(context.Background(), o.internalTag)
		}
	})
	return retErr
}

// ---------- core.Outbound 实现 ----------

func (o *Outbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	xdst := toXrayDestination(xraynet.Network_TCP, dst)
	upR, upW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	dnR, dnW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))

	obLink := &transport.Link{Reader: upR, Writer: dnW}
	cliLink := &transport.Link{Reader: dnR, Writer: upW}

	dctx, dcancel := context.WithCancel(o.baseCtx)
	stopParent := context.AfterFunc(ctx, dcancel)
	dctx = session.ContextWithOutbounds(dctx, []*session.Outbound{{Target: xdst}})

	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		stopParent()
		dcancel()
		return nil, net.ErrClosed
	}
	o.wg.Add(1)
	o.mu.Unlock()
	go func() {
		defer o.wg.Done()
		defer stopParent()
		defer dcancel()
		o.handler.Dispatch(dctx, obLink)
		_ = common.Close(dnW)
		_ = common.Interrupt(upR)
	}()

	return newLinkConn(cliLink, dcancel, dst.String()), nil
}

func (o *Outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	pctx, pcancel := context.WithCancel(o.baseCtx)
	stopParent := context.AfterFunc(ctx, pcancel)
	return &xoutPacketConn{
		ob:         o,
		ctx:        pctx,
		cancel:     pcancel,
		stopParent: stopParent,
		readyCh:    make(chan struct{}),
	}, nil
}

func toXrayDestination(netw xraynet.Network, dst core.Destination) xraynet.Destination {
	var addr xraynet.Address
	if dst.IsDomain() {
		addr = xraynet.DomainAddress(dst.Host)
	} else {
		addr = xraynet.IPAddress(dst.Addr.Unmap().AsSlice())
	}
	return xraynet.Destination{
		Network: netw,
		Address: addr,
		Port:    xraynet.Port(dst.Port),
	}
}
