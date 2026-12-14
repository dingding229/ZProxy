// Package httpproxy 使用标准库实现 HTTP CONNECT 出站（可选 TLS）。
package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/bindlog"
)

const defaultDialTimeout = 10 * time.Second

var ErrUDPNotSupported = errors.New("http outbound: udp not supported")

type Config struct {
	Server        string
	Port          int
	Username      string
	Password      string
	TLS           bool
	ServerName    string
	SendThroughV4 string
	SendThroughV6 string
}

type Outbound struct {
	cfg               Config
	addr              string
	authHdr           string
	dialer            net.Dialer
	sendV4            netip.Addr
	sendV6            netip.Addr
	testAfterResponse func() // 仅单测用于确定性复现 dctx 超时竞态
}

var _ core.Outbound = (*Outbound)(nil)

func New(cfg Config) (*Outbound, error) {
	if cfg.Server == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("http outbound: invalid server %s:%d", cfg.Server, cfg.Port)
	}
	var authHdr string
	if cfg.Username != "" || cfg.Password != "" {
		tok := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		authHdr = "Basic " + tok
	}
	var sendV4, sendV6 netip.Addr
	if s := strings.TrimSpace(cfg.SendThroughV4); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsValid() || a.Zone() != "" || !a.Unmap().Is4() {
			return nil, fmt.Errorf("http outbound: invalid send_through_v4 %q", cfg.SendThroughV4)
		}
		sendV4 = a.Unmap()
	}
	if s := strings.TrimSpace(cfg.SendThroughV6); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsValid() || a.Zone() != "" || !a.Unmap().Is6() {
			return nil, fmt.Errorf("http outbound: invalid send_through_v6 %q", cfg.SendThroughV6)
		}
		sendV6 = a.Unmap()
	}
	return &Outbound{
		cfg:     cfg,
		addr:    net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port)),
		authHdr: authHdr,
		dialer:  net.Dialer{Timeout: defaultDialTimeout},
		sendV4:  sendV4,
		sendV6:  sendV6,
	}, nil
}

func (o *Outbound) dialServer(ctx context.Context) (net.Conn, error) {
	if !o.sendV4.IsValid() && !o.sendV6.IsValid() {
		return o.dialer.DialContext(ctx, "tcp", o.addr)
	}
	var targetIP netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(o.cfg.Server, "[]")); err == nil && a.IsValid() {
		targetIP = a.Unmap()
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", o.cfg.Server)
		if err != nil || len(ips) == 0 {
			if err != nil {
				return nil, fmt.Errorf("resolve %s: %w", o.cfg.Server, err)
			}
			return nil, fmt.Errorf("resolve %s: no IP", o.cfg.Server)
		}
		targetIP = ips[0].Unmap()
	}
	d := o.dialer
	network := "tcp4"
	var bound netip.Addr
	if targetIP.Is4() {
		if o.sendV4.IsValid() {
			d.LocalAddr = &net.TCPAddr{IP: net.IP(o.sendV4.AsSlice())}
			bound = o.sendV4
		}
	} else {
		network = "tcp6"
		if o.sendV6.IsValid() {
			d.LocalAddr = &net.TCPAddr{IP: net.IP(o.sendV6.AsSlice())}
			bound = o.sendV6
		}
	}
	conn, err := d.DialContext(ctx, network, net.JoinHostPort(targetIP.String(), strconv.Itoa(o.cfg.Port)))
	if err != nil && bound.IsValid() {
		bindlog.WarnIfLocalBindError("http outbound: bind local source failed", bound.String(), err, "server", o.addr)
		return nil, fmt.Errorf("via local %s: %w", bound.String(), err)
	}
	return conn, err
}

func (o *Outbound) Close() error { return nil }

func validateConnectHost(dst core.Destination) error {
	if !dst.IsDomain() {
		return nil
	}
	if dst.Host == "" {
		return errors.New("http outbound: empty target host")
	}
	for i := 0; i < len(dst.Host); i++ {
		c := dst.Host[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("http outbound: invalid character 0x%02x in target host", c)
		}
	}
	return nil
}

func (o *Outbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	if err := validateConnectHost(dst); err != nil {
		return nil, err
	}
	timeout := o.dialer.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := o.dialServer(dctx)
	if err != nil {
		return nil, fmt.Errorf("http outbound: dial %s: %w", o.addr, err)
	}

	var conn net.Conn = rawConn
	if o.cfg.TLS {
		sni := o.cfg.ServerName
		if sni == "" {
			sni = o.cfg.Server
		}
		tc := tls.Client(rawConn, &tls.Config{ServerName: sni})
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("http outbound: tls handshake: %w", err)
		}
		conn = tc
	}

	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// M19：握手读写期间响应 ctx 取消，立即关闭底层连接打断阻塞。
	stopCancel := context.AfterFunc(dctx, func() { _ = conn.Close() })
	defer stopCancel()

	target := dst.String()
	reqLine := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if o.authHdr != "" {
		reqLine += "Proxy-Authorization: " + o.authHdr + "\r\n"
	}
	reqLine += "\r\n"

	if _, err := conn.Write([]byte(reqLine)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http outbound: write connect: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("http outbound: read connect response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("http outbound: connect rejected with HTTP %d", resp.StatusCode)
	}
	if o.testAfterResponse != nil {
		o.testAfterResponse()
	}
	if !stopCancel() {
		_ = conn.Close()
		if err := dctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}
	_ = conn.SetDeadline(time.Time{})

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

func (o *Outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return nil, ErrUDPNotSupported
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.br != nil && c.br.Buffered() > 0 {
		return c.br.Read(p)
	}
	c.br = nil
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
