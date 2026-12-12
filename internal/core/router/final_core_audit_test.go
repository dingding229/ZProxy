package router

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func quicHKDFExpandLabel(secret []byte, label string, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1)
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[3+len(fullLabel)] = 0
	out := make([]byte, length)
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, secret, info), out)
	return out
}

// buildTestQUICInitial 构造符合 RFC 9000/9001 的 QUIC v1 Initial 报文（内含带 SNI 的 TLS ClientHello CRYPTO 帧），
// 供测试真实 UDP QUIC 嗅探路径。
func buildTestQUICInitial(sni string) []byte {
	tlsRec := buildTLSClientHello(sni)
	ch := tlsRec[5:] // 去掉 5 字节 TLS Record 头，保留 Handshake 消息

	// CRYPTO frame: type=0x06, offset=0x00, 2-byte varint len (0x4000 | len), data
	frame := make([]byte, 0, 1200)
	frame = append(frame, 0x06, 0x00, byte(0x40|(len(ch)>>8)), byte(len(ch)))
	frame = append(frame, ch...)
	for len(frame) < 1150 {
		frame = append(frame, 0x00) // PADDING frames
	}

	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	initialSalt := []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
		0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a,
	}
	initSecret := hkdf.Extract(sha256.New, dcid, initialSalt)
	clientSecret := quicHKDFExpandLabel(initSecret, "client in", 32)
	key := quicHKDFExpandLabel(clientSecret, "quic key", 16)
	iv := quicHKDFExpandLabel(clientSecret, "quic iv", 12)
	hpKey := quicHKDFExpandLabel(clientSecret, "quic hp", 16)

	// Long header: Initial (type 0), 1-byte packet number (pnLen-1 = 0 -> first byte 0xc0)
	pn := []byte{0x01}
	payloadLen := len(pn) + len(frame) + 16 // pn + plaintext + GCM tag
	hdr := make([]byte, 0, 32)
	hdr = append(hdr, 0xc0)                   // Long Header | Fixed Bit | Initial | PN len=1
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01) // QUIC v1
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // SCID len=0
	hdr = append(hdr, 0x00) // Token len=0
	hdr = append(hdr, byte(0x40|(payloadLen>>8)), byte(payloadLen))
	pnOffset := len(hdr)
	hdr = append(hdr, pn...)

	nonce := make([]byte, 12)
	copy(nonce, iv)
	nonce[11] ^= pn[0]

	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	ct := aead.Seal(nil, nonce, frame, hdr)

	pkt := make([]byte, len(hdr)+len(ct))
	copy(pkt, hdr)
	copy(pkt[len(hdr):], ct)

	// Header protection
	sampleOffset := pnOffset + 4
	hpBlk, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	return pkt
}

type stubDirectOutbound struct {
	stubOutbound
	resolveAddr func(ctx context.Context, dst core.Destination) (netip.Addr, error)
}

func (s *stubDirectOutbound) ResolveAddr(ctx context.Context, dst core.Destination) (netip.Addr, error) {
	return s.resolveAddr(ctx, dst)
}

type stubProxyBaseOutbound struct {
	stubOutbound
	resolveProxy func(ctx context.Context, host string) (netip.Addr, error)
}

func (s *stubProxyBaseOutbound) ResolveProxyAddr(ctx context.Context, host string) (netip.Addr, error) {
	return s.resolveProxy(ctx, host)
}

type stubOutMgr struct {
	obs map[string]core.Outbound
}

func (m *stubOutMgr) Acquire(tag string) (core.Outbound, func(), bool) {
	ob, ok := m.obs[tag]
	return ob, func() {}, ok
}

type mockUDPPacketConn struct {
	mu      sync.Mutex
	written int
	closed  bool
}

func (m *mockUDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {}
}
func (m *mockUDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	m.written++
	m.mu.Unlock()
	return len(p), nil
}
func (m *mockUDPPacketConn) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}
func (m *mockUDPPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345} }
func (m *mockUDPPacketConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockUDPPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockUDPPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func (m *mockUDPPacketConn) Written() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.written
}

type blockingReadPacketConn struct {
	mockUDPPacketConn
	done chan struct{}
	once sync.Once
}

func newBlockingReadPacketConn() *blockingReadPacketConn {
	return &blockingReadPacketConn{done: make(chan struct{})}
}

func (m *blockingReadPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-m.done
	return 0, nil, net.ErrClosed
}

func (m *blockingReadPacketConn) Close() error {
	m.once.Do(func() { close(m.done) })
	return m.mockUDPPacketConn.Close()
}

type scriptedClientPacketConn struct {
	pkts []testPkt
	idx  int
	done chan struct{}
	once sync.Once
}

func (c *scriptedClientPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	if c.idx >= len(c.pkts) {
		<-c.done
		return 0, core.Destination{}, io.EOF
	}
	p := c.pkts[c.idx]
	c.idx++
	n := copy(b, p.data)
	return n, p.dst, nil
}
func (c *scriptedClientPacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	return len(b), nil
}
func (c *scriptedClientPacketConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

// TestCORE01_UDPSniffOverrideCannotBypassBlockRule 验证 UDP 路径开启 Sniffing+Override 时，
// 伪造允许的 QUIC SNI 无法绕过基于原始目标域名的 block 访问规则（M26）。
func TestCORE01_UDPSniffOverrideCannotBypassBlockRule(t *testing.T) {
	outPC := newBlockingReadPacketConn()
	out := &stubDirectOutbound{
		stubOutbound: stubOutbound{
			listenPacket: func(ctx context.Context) (net.PacketConn, error) {
				return outPC, nil
			},
		},
		resolveAddr: func(ctx context.Context, dst core.Destination) (netip.Addr, error) {
			return netip.MustParseAddr("93.184.216.34"), nil
		},
	}

	r := New(out, tracker.New(), stats.New(), nil)
	cr, err := CompileRouting(&wire.RoutingSpec{
		DefaultOutbound: wire.OutboundTagDirect,
		Sniffing: wire.SniffingSpec{
			Enabled:  true,
			Override: true,
		},
		Rules: []wire.RoutingRule{{
			ID:           10,
			Protocols:    []string{"quic"},
			OutboundTag:  wire.OutboundTagDirect,
		}},
	}, nil, nil)
	if err != nil {
		t.Fatalf("compile routing: %v", err)
	}
	r.SetCompiledRouter(cr)
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID:        1,
			Name:      "block-bad",
			MatchType: wire.AccessRuleMatchDomainSuffix,
			Pattern:   "blocked.example.com",
			Action:    wire.AccessRuleActionBlock,
			Priority:  1,
			AllUsers:  true,
		}},
	})

	var hitCount atomic.Int32
	r.SetAccessRuleCallbacks(func(h wire.AccessRuleHit) {
		if h.RuleID == 1 && h.Action == wire.AccessRuleActionBlock {
			hitCount.Add(1)
		}
	}, nil)

	quicPkt := buildTestQUICInitial("allowed.example.com")
	if proto, dom := SniffUDPPayload(quicPkt); proto != "quic" || dom != "allowed.example.com" {
		t.Fatalf("test fixture broken: got proto=%q dom=%q", proto, dom)
	}

	cliPC := &scriptedClientPacketConn{
		pkts: []testPkt{{
			data: quicPkt,
			dst:  core.Destination{Host: "blocked.example.com", Port: 443},
		}},
		done: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.HandlePacket(ctx, core.Metadata{
			Inbound:  "in-1",
			UserID:   1,
			Network:  "udp",
			Source:   netip.MustParseAddrPort("198.51.100.1:40000"),
			Destination: core.Destination{Host: "blocked.example.com", Port: 443},
		}, cliPC)
	}()

	time.Sleep(80 * time.Millisecond)
	cancel()
	<-done

	if outPC.Written() != 0 {
		t.Fatalf("CORE-01: forged QUIC SNI bypassed domain block rule (forwarded %d packets)", outPC.Written())
	}
	if hitCount.Load() == 0 {
		t.Fatalf("CORE-01: expected block access rule hit to be recorded")
	}
}

// TestCORE02_IPCIDRRespectsHigherPriorityDomainAllow 验证高优先级域名 allow 不会被低优先级 ip_cidr block 覆盖，
// 反之高优先级 ip_cidr block 仍优先拦截低优先级域名 allow（TCP 与 UDP 均验证）。
func TestCORE02_IPCIDRRespectsHigherPriorityDomainAllow(t *testing.T) {
	t.Run("TCP_high_prio_domain_allow_beats_low_prio_ip_cidr_block", func(t *testing.T) {
		var dialed atomic.Int32
		out := &stubDirectOutbound{
			stubOutbound: stubOutbound{
				dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
					dialed.Add(1)
					s1, s2 := net.Pipe()
					go func() {
						_, _ = io.CopyN(io.Discard, s2, 2)
						_ = s2.Close()
					}()
					return s1, nil
				},
			},
			resolveAddr: func(ctx context.Context, dst core.Destination) (netip.Addr, error) {
				return netip.MustParseAddr("93.184.216.34"), nil
			},
		}
		r := New(out, tracker.New(), stats.New(), nil)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{
				{
					ID: 1, Name: "allow-domain", MatchType: wire.AccessRuleMatchDomain,
					Pattern: "allowed.example.com", Action: wire.AccessRuleActionLog,
					Priority: 1, AllUsers: true,
				},
				{
					ID: 2, Name: "block-cidr", MatchType: wire.AccessRuleMatchIPCIDR,
					Pattern: "93.184.216.0/24", Action: wire.AccessRuleActionBlock,
					Priority: 100, AllUsers: true,
				},
			},
		})

		c1, c2 := net.Pipe()
		go func() {
			_, _ = c2.Write([]byte("hi"))
			_ = c2.Close()
		}()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound:     "in-1",
			UserID:      1,
			Network:     "tcp",
			Source:      netip.MustParseAddrPort("198.51.100.2:12345"),
			Destination: core.Destination{Host: "allowed.example.com", Port: 443},
		}, c1)

		if dialed.Load() != 1 {
			t.Fatalf("CORE-02: expected higher-priority domain allow to permit dial, got dialed=%d", dialed.Load())
		}
	})

	t.Run("TCP_high_prio_ip_cidr_block_beats_low_prio_domain_allow", func(t *testing.T) {
		var dialed atomic.Int32
		out := &stubDirectOutbound{
			stubOutbound: stubOutbound{
				dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
					dialed.Add(1)
					s1, s2 := net.Pipe()
					_ = s2.Close()
					return s1, nil
				},
			},
			resolveAddr: func(ctx context.Context, dst core.Destination) (netip.Addr, error) {
				return netip.MustParseAddr("93.184.216.34"), nil
			},
		}
		r := New(out, tracker.New(), stats.New(), nil)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{
				{
					ID: 1, Name: "block-cidr", MatchType: wire.AccessRuleMatchIPCIDR,
					Pattern: "93.184.216.0/24", Action: wire.AccessRuleActionBlock,
					Priority: 1, AllUsers: true,
				},
				{
					ID: 2, Name: "allow-domain", MatchType: wire.AccessRuleMatchDomain,
					Pattern: "allowed.example.com", Action: wire.AccessRuleActionLog,
					Priority: 100, AllUsers: true,
				},
			},
		})

		c1, c2 := net.Pipe()
		defer c2.Close()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound:     "in-1",
			UserID:      1,
			Network:     "tcp",
			Source:      netip.MustParseAddrPort("198.51.100.2:12346"),
			Destination: core.Destination{Host: "allowed.example.com", Port: 443},
		}, c1)

		if dialed.Load() != 0 {
			t.Fatalf("CORE-02: expected higher-priority ip_cidr block to reject dial, got dialed=%d", dialed.Load())
		}
	})

	t.Run("UDP_high_prio_domain_allow_beats_low_prio_ip_cidr_block", func(t *testing.T) {
		outPC := newBlockingReadPacketConn()
		out := &stubDirectOutbound{
			stubOutbound: stubOutbound{
				listenPacket: func(ctx context.Context) (net.PacketConn, error) {
					return outPC, nil
				},
			},
			resolveAddr: func(ctx context.Context, dst core.Destination) (netip.Addr, error) {
				return netip.MustParseAddr("93.184.216.34"), nil
			},
		}
		r := New(out, tracker.New(), stats.New(), nil)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{
				{
					ID: 1, Name: "allow-domain", MatchType: wire.AccessRuleMatchDomain,
					Pattern: "allowed.example.com", Action: wire.AccessRuleActionLog,
					Priority: 1, AllUsers: true,
				},
				{
					ID: 2, Name: "block-cidr", MatchType: wire.AccessRuleMatchIPCIDR,
					Pattern: "93.184.216.0/24", Action: wire.AccessRuleActionBlock,
					Priority: 100, AllUsers: true,
				},
			},
		})
		cliPC := &scriptedClientPacketConn{
			pkts: []testPkt{{
				data: []byte("hello"),
				dst:  core.Destination{Host: "allowed.example.com", Port: 53},
			}},
			done: make(chan struct{}),
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.HandlePacket(ctx, core.Metadata{
				Inbound:     "in-1",
				UserID:      1,
				Network:     "udp",
				Source:      netip.MustParseAddrPort("198.51.100.3:40001"),
				Destination: core.Destination{Host: "allowed.example.com", Port: 53},
			}, cliPC)
		}()
		time.Sleep(80 * time.Millisecond)
		cancel()
		<-done

		if outPC.Written() != 1 {
			t.Fatalf("CORE-02: expected UDP packet allowed by higher-priority domain rule, written=%d", outPC.Written())
		}
	})
}

// TestCORE03_AccessRuleIPv4MappedCIDR 验证 IPv4-mapped IPv6 CIDR（::ffff:10.0.0.0/104）
// 归一化后能正确匹配 IPv4 目标地址。
func TestCORE03_AccessRuleIPv4MappedCIDR(t *testing.T) {
	ar := CompileAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID:        1,
			Name:      "block-v4-mapped",
			MatchType: wire.AccessRuleMatchIPCIDR,
			Pattern:   "::ffff:10.0.0.0/104",
			Action:    wire.AccessRuleActionBlock,
			Priority:  1,
			AllUsers:  true,
		}},
	})
	if rule, hit := ar.MatchIPCIDR(1, "10.1.2.3"); !hit || rule.Action != wire.AccessRuleActionBlock {
		t.Fatalf("CORE-03: MatchIPCIDR failed for ::ffff:10.0.0.0/104 vs 10.1.2.3 (hit=%v)", hit)
	}
	if rule, hit := ar.Match(1, "", "10.9.8.7", 80, ""); !hit || rule.Action != wire.AccessRuleActionBlock {
		t.Fatalf("CORE-03: Match failed for ::ffff:10.0.0.0/104 vs 10.9.8.7 (hit=%v)", hit)
	}
	if _, hit := ar.MatchIPCIDR(1, "11.1.2.3"); hit {
		t.Fatalf("CORE-03: ::ffff:10.0.0.0/104 unexpectedly matched 11.1.2.3")
	}
}

// TestCORE06_HasIPCIDRForUserSkipsUnrelatedUsers 验证仅对适用 ip_cidr 规则的用户触发本地 DNS 预解析，
// 无 ip_cidr 规则的其他用户走代理出站不触发本地解析。
func TestCORE06_HasIPCIDRForUserSkipsUnrelatedUsers(t *testing.T) {
	var proxyResolveCount atomic.Int32
	baseDirect := &stubProxyBaseOutbound{
		resolveProxy: func(ctx context.Context, host string) (netip.Addr, error) {
			proxyResolveCount.Add(1)
			return netip.MustParseAddr("93.184.216.34"), nil
		},
	}
	proxyOut := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			s1, s2 := net.Pipe()
			go func() {
				_, _ = io.CopyN(io.Discard, s2, 2)
				_ = s2.Close()
			}()
			return s1, nil
		},
	}

	r := New(baseDirect, tracker.New(), stats.New(), nil)
	r.SetOutboundResolver(&stubOutMgr{obs: map[string]core.Outbound{"proxy-1": proxyOut}})
	cr, err := CompileRouting(&wire.RoutingSpec{DefaultOutbound: "proxy-1"}, nil, nil)
	if err != nil {
		t.Fatalf("compile routing: %v", err)
	}
	r.SetCompiledRouter(cr)
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID:        1,
			Name:      "u2-cidr",
			MatchType: wire.AccessRuleMatchIPCIDR,
			Pattern:   "198.18.0.0/15",
			Action:    wire.AccessRuleActionBlock,
			Priority:  1,
			AllUsers:  false,
			UserIDs:   []int64{2},
		}},
	})

	// User 1 无 ip_cidr 规则：不应触发 ResolveProxyAddr
	c1, c2 := net.Pipe()
	go func() {
		_, _ = c2.Write([]byte("ok"))
		_ = c2.Close()
	}()
	r.HandleTCP(context.Background(), core.Metadata{
		Inbound:     "in-1",
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("198.51.100.10:10001"),
		Destination: core.Destination{Host: "internal.corp", Port: 443},
	}, c1)

	if proxyResolveCount.Load() != 0 {
		t.Fatalf("CORE-06: unrelated user 1 triggered local DNS resolve (%d times)", proxyResolveCount.Load())
	}

	// User 2 有 ip_cidr 规则：应触发 ResolveProxyAddr
	c3, c4 := net.Pipe()
	go func() {
		_, _ = c4.Write([]byte("ok"))
		_ = c4.Close()
	}()
	r.HandleTCP(context.Background(), core.Metadata{
		Inbound:     "in-1",
		UserID:      2,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("198.51.100.10:10002"),
		Destination: core.Destination{Host: "example.com", Port: 443},
	}, c3)

	if proxyResolveCount.Load() != 1 {
		t.Fatalf("CORE-06: expected user 2 to trigger local DNS resolve once, got %d", proxyResolveCount.Load())
	}
}

// TestCORE07_PreSniffBlockRespectsHigherPriorityProtocolAllow 验证存在更高优先级的 protocol=allow 规则时，
// 嗅探前置阻断不会跳过协议规则误拦截合法 TLS 流量。
func TestCORE07_PreSniffBlockRespectsHigherPriorityProtocolAllow(t *testing.T) {
	var dialed atomic.Int32
	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			dialed.Add(1)
			s1, s2 := net.Pipe()
			go func() {
				_, _ = io.Copy(io.Discard, s2)
				_ = s2.Close()
			}()
			return s1, nil
		},
	}
	r := New(out, tracker.New(), stats.New(), nil)
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{
				ID: 1, Name: "allow-tls", MatchType: wire.AccessRuleMatchProtocol,
				Pattern: "tls", Action: wire.AccessRuleActionLog,
				Priority: 1, AllUsers: true,
			},
			{
				ID: 2, Name: "block-domain", MatchType: wire.AccessRuleMatchDomain,
				Pattern: "example.com", Action: wire.AccessRuleActionBlock,
				Priority: 2, AllUsers: true,
			},
		},
	})

	hello := buildTLSClientHello("example.com")
	c1, c2 := net.Pipe()
	go func() {
		_, _ = c2.Write(hello)
		_ = c2.Close()
	}()
	// 让 mock server 读完 hello 后关闭，避免触发半关闭等待
	out.dialTCP = func(ctx context.Context, dst core.Destination) (net.Conn, error) {
		dialed.Add(1)
		s1, s2 := net.Pipe()
		go func() {
			_, _ = io.CopyN(io.Discard, s2, int64(len(hello)))
			_ = s2.Close()
		}()
		return s1, nil
	}

	r.HandleTCP(context.Background(), core.Metadata{
		Inbound:     "in-1",
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("198.51.100.20:20000"),
		Destination: core.Destination{Host: "example.com", Port: 443},
	}, c1)

	if dialed.Load() != 1 {
		t.Fatalf("CORE-07: pre-sniff block overrode higher-priority protocol=tls allow rule (dialed=%d)", dialed.Load())
	}
}

// TestR2_11_StrictModeVsRemoteDNSCompat 验证 R2-11：
// 1. 严格模式（AccessControlStrict）：代理出站存在 ip_cidr 规则且本地解析失败时 fail-closed 拒绝；
//    解析成功时将已校验 IP 绑定为实际拨号目标；目标为域名时仍对域名访问规则执行 SNI 嗅探（M26）。
// 2. 远端 DNS 兼容模式（AccessControlRemoteDNSCompat）：本地解析失败按不匹配处理，保留原始域名交代理。
func TestR2_11_StrictModeVsRemoteDNSCompat(t *testing.T) {
	t.Run("strict_proxy_unresolved_fail_closed_and_resolved_binds_ip", func(t *testing.T) {
		var mu sync.Mutex
		var dialed []core.Destination

		baseDirect := &stubProxyBaseOutbound{
			resolveProxy: func(ctx context.Context, host string) (netip.Addr, error) {
				if host == "ok.example" {
					return netip.MustParseAddr("198.51.100.5"), nil
				}
				return netip.Addr{}, errors.New("nxdomain")
			},
		}
		proxyOut := &stubOutbound{
			dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, dst)
				mu.Unlock()
				s1, s2 := net.Pipe()
				go func() {
					_, _ = io.CopyN(io.Discard, s2, 2)
					_ = s2.Close()
				}()
				return s1, nil
			},
		}

		r := New(baseDirect, tracker.New(), stats.New(), nil)
		// R2-11：默认即为严格模式，无需显式 SetAccessControlMode
		if r.AccessControlMode() != AccessControlStrict {
			t.Fatalf("R2-11: expected default mode to be AccessControlStrict, got %v", r.AccessControlMode())
		}
		r.SetOutboundResolver(&stubOutMgr{obs: map[string]core.Outbound{"proxy-1": proxyOut}})
		cr, err := CompileRouting(&wire.RoutingSpec{DefaultOutbound: "proxy-1"}, nil, nil)
		if err != nil {
			t.Fatalf("compile routing: %v", err)
		}
		r.SetCompiledRouter(cr)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{{
				ID: 1, Name: "block-cidr", MatchType: wire.AccessRuleMatchIPCIDR,
				Pattern: "203.0.113.0/24", Action: wire.AccessRuleActionBlock,
				Priority: 1, AllUsers: true,
			}},
		})

		// 无法解析的远端域名：严格模式必须拒绝
		c1, c2 := net.Pipe()
		defer c2.Close()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "remote-only.internal", Port: 443},
		}, c1)

		mu.Lock()
		if len(dialed) != 0 {
			mu.Unlock()
			t.Fatalf("R2-11 strict: expected unresolved proxy domain rejected, got dials=%v", dialed)
		}
		mu.Unlock()

		// 可解析的允许域名：严格模式必须将已校验 IP 绑定为拨号目标
		c3, c4 := net.Pipe()
		go func() {
			_, _ = c4.Write([]byte("ok"))
			_ = c4.Close()
		}()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "ok.example", Port: 443},
		}, c3)

		mu.Lock()
		if len(dialed) != 1 || dialed[0].IsDomain() || dialed[0].Addr != netip.MustParseAddr("198.51.100.5") {
			mu.Unlock()
			t.Fatalf("R2-11 strict: expected proxy dial bound to verified IP 198.51.100.5, got %v", dialed)
		}
		mu.Unlock()
	})

	t.Run("strict_sniffs_domain_dest_for_forged_sni", func(t *testing.T) {
		var dialed atomic.Int32
		out := &stubOutbound{
			dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
				dialed.Add(1)
				s1, s2 := net.Pipe()
				_ = s2.Close()
				return s1, nil
			},
		}
		r := New(out, tracker.New(), stats.New(), nil)
		// R2-11：默认即为严格模式，无需显式调用 SetAccessControlMode
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{{
				ID: 1, Name: "block-evil", MatchType: wire.AccessRuleMatchDomain,
				Pattern: "evil.example", Action: wire.AccessRuleActionBlock,
				Priority: 1, AllUsers: true,
			}},
		})

		c1, c2 := net.Pipe()
		go func() {
			_, _ = c2.Write(buildTLSClientHello("evil.example"))
			_ = c2.Close()
		}()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "innocent.example", Port: 443},
		}, c1)

		if dialed.Load() != 0 {
			t.Fatalf("R2-11 strict: expected domain dest with blocked SNI to be sniffed and rejected, dialed=%d", dialed.Load())
		}
	})
}

// TestR2_11_PortHeuristicDoesNotOverrideExplicitProtocolRule 验证端口启发式（如端口 22）
// 不得覆盖管理员显式配置的协议访问规则。
func TestR2_11_PortHeuristicDoesNotOverrideExplicitProtocolRule(t *testing.T) {
	var dialed atomic.Int32
	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			dialed.Add(1)
			s1, s2 := net.Pipe()
			_ = s2.Close()
			return s1, nil
		},
	}
	r := New(out, tracker.New(), stats.New(), nil)
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID: 1, Name: "block-tls", MatchType: wire.AccessRuleMatchProtocol,
			Pattern: "tls", Action: wire.AccessRuleActionBlock,
			Priority: 1, AllUsers: true,
		}},
	})

	c1, c2 := net.Pipe()
	go func() {
		_, _ = c2.Write(buildTLSClientHello("example.com"))
		_ = c2.Close()
	}()
	r.HandleTCP(context.Background(), core.Metadata{
		Inbound: "in-1", UserID: 1, Network: "tcp",
		Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.8"), Port: 22},
	}, c1)

	if dialed.Load() != 0 {
		t.Fatalf("R2-11: port 22 heuristic skipped sniffing and bypassed explicit protocol=tls block rule (dialed=%d)", dialed.Load())
	}
}

// TestN14_StrictDomainRuleOverridesServerFirstPortHeuristic 验证 N14：
// 严格模式下，存在需要应用层 SNI/Host 校验的域名访问规则时，即使目标端口属于 server-first 启发式端口（如 22/25），
// 也不得跳过嗅探而放行伪造 SNI 或直连 IP 逃逸；远端 DNS 兼容模式下对域名目标仍可跳过嗅探。
func TestN14_StrictDomainRuleOverridesServerFirstPortHeuristic(t *testing.T) {
	t.Run("strict_ip_dest_port22_sniffs_and_blocks_domain", func(t *testing.T) {
		var dialed atomic.Int32
		out := &stubOutbound{
			dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
				dialed.Add(1)
				s1, s2 := net.Pipe()
				_ = s2.Close()
				return s1, nil
			},
		}
		r := New(out, tracker.New(), stats.New(), nil)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{{
				ID: 1, Name: "block-evil", MatchType: wire.AccessRuleMatchDomain,
				Pattern: "evil.example", Action: wire.AccessRuleActionBlock,
				Priority: 1, AllUsers: true,
			}},
		})

		c1, c2 := net.Pipe()
		go func() {
			_, _ = c2.Write(buildTLSClientHello("evil.example"))
			_ = c2.Close()
		}()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.8"), Port: 22},
		}, c1)

		if dialed.Load() != 0 {
			t.Fatalf("N14: server-first port 22 heuristic skipped sniffing in strict mode and bypassed domain block rule (dialed=%d)", dialed.Load())
		}
	})

	t.Run("strict_domain_dest_port22_sniffs_forged_sni", func(t *testing.T) {
		var dialed atomic.Int32
		out := &stubOutbound{
			dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
				dialed.Add(1)
				s1, s2 := net.Pipe()
				_ = s2.Close()
				return s1, nil
			},
		}
		r := New(out, tracker.New(), stats.New(), nil)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{{
				ID: 1, Name: "block-evil", MatchType: wire.AccessRuleMatchDomain,
				Pattern: "evil.example", Action: wire.AccessRuleActionBlock,
				Priority: 1, AllUsers: true,
			}},
		})

		c1, c2 := net.Pipe()
		go func() {
			_, _ = c2.Write(buildTLSClientHello("evil.example"))
			_ = c2.Close()
		}()
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "innocent.example", Port: 22},
		}, c1)

		if dialed.Load() != 0 {
			t.Fatalf("N14: server-first port 22 heuristic skipped sniffing for domain dest in strict mode (dialed=%d)", dialed.Load())
		}
	})
}

// TestR2_25_BurstThenIdleReleasesBuffer 验证真实 *net.TCPConn 在大块发送后转静默时，
// 进入阻塞读之前立即归还全部 32KiB 缓冲（tcpHeldBufs 归零且不滞留每连接 64KiB 堆内存）。
func TestR2_25_BurstThenIdleReleasesBuffer(t *testing.T) {
	if !hasUnixSyscallWait {
		t.Skip("unix-only test")
	}

	var tcpHeldBufs atomic.Int64
	onTCPBufChange = func(delta int64) {
		tcpHeldBufs.Add(delta)
	}
	defer func() { onTCPBufChange = nil }()

	const (
		numConns  = 32
		burstSize = 128 * 1024
	)

	// 准备上游 TCP echo/drain 监听与入站 TCP 监听
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	inLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen inbound: %v", err)
	}
	defer inLn.Close()

	var upConnsMu sync.Mutex
	var upConns []net.Conn
	defer func() {
		upConnsMu.Lock()
		for _, c := range upConns {
			_ = c.Close()
		}
		upConnsMu.Unlock()
	}()

	var drained atomic.Int32
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			upConnsMu.Lock()
			upConns = append(upConns, c)
			upConnsMu.Unlock()
			go func(conn net.Conn) {
				if _, err := io.CopyN(io.Discard, conn, burstSize); err == nil {
					drained.Add(1)
				}
				// 保持静默不关闭，模拟长连接大块发送后转静默
			}(c)
		}
	}()

	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			return net.Dial("tcp", upLn.Addr().String())
		},
	}
	r := New(out, tracker.New(), stats.New(), nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	go func() {
		for {
			c, err := inLn.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				r.HandleTCP(ctx, core.Metadata{
					Inbound:     "in-1",
					UserID:      1,
					Network:     "tcp",
					Source:      netip.MustParseAddrPort("127.0.0.1:50000"),
					Destination: core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: 80},
				}, conn)
			}(c)
		}
	}()

	payload := make([]byte, burstSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	clients := make([]net.Conn, 0, numConns)
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
	}()
	for i := 0; i < numConns; i++ {
		c, err := net.Dial("tcp", inLn.Addr().String())
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		clients = append(clients, c)
		if _, err := c.Write(payload); err != nil {
			t.Fatalf("write burst %d: %v", i, err)
		}
	}

	// 等待全部 32 条连接的大块数据被上游收完并转入静默
	deadline := time.Now().Add(5 * time.Second)
	for drained.Load() < numConns && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if drained.Load() < numConns {
		t.Fatalf("only %d/%d bursts drained", drained.Load(), numConns)
	}

	// 静默后所有方向应已归还 32KiB 缓冲（在 R2-25 修复前，每条连接的上行方向会一直持有 32KiB 直到下次 Read 返回）
	idleDeadline := time.Now().Add(2 * time.Second)
	for tcpHeldBufs.Load() != 0 && time.Now().Before(idleDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if held := tcpHeldBufs.Load(); held != 0 {
		t.Fatalf("R2-25: expected 0 held 32KiB buffers after burst->idle transition, got %d (%d KiB)", held, held*32)
	}

	// 额外确认 GC 后池内/在途堆内存正常收敛
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("R2-25 burst->idle (%d conns x %dKiB): tcpHeldBufs=%d HeapInuse=%dKiB", numConns, burstSize/1024, tcpHeldBufs.Load(), ms.HeapInuse/1024)

	cancel()
	for _, c := range clients {
		_ = c.Close()
	}
	wg.Wait()
}
