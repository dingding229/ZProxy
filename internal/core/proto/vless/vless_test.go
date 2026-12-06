package vless_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/reality"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/proto/vless"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func buildVLESSReq(uuid [16]byte, addons []byte, cmd byte, dst core.Destination) []byte {
	var b bytes.Buffer
	b.WriteByte(vless.Version)
	b.Write(uuid[:])
	b.WriteByte(byte(len(addons)))
	b.Write(addons)
	b.WriteByte(cmd)
	if cmd == vless.CmdMux {
		return b.Bytes()
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], dst.Port)
	b.Write(p[:])
	if dst.IsDomain() {
		b.WriteByte(vless.AddrTypeDomain)
		b.WriteByte(byte(len(dst.Host)))
		b.WriteString(dst.Host)
	} else if dst.Addr.Is4() {
		b.WriteByte(vless.AddrTypeIPv4)
		a4 := dst.Addr.As4()
		b.Write(a4[:])
	} else {
		b.WriteByte(vless.AddrTypeIPv6)
		a16 := dst.Addr.As16()
		b.Write(a16[:])
	}
	return b.Bytes()
}

func TestParseRequest(t *testing.T) {
	u, err := vless.ParseUUID("11111111-2222-3333-4444-555555555555")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}

	// IPv4 + 非空 addons
	raw := buildVLESSReq(u, []byte{0x0a, 0x0b, 0x0c}, vless.CmdTCP, core.Destination{
		Addr: netip.MustParseAddr("1.2.3.4"), Port: 443,
	})
	req, err := vless.ParseRequest(bytes.NewReader(raw))
	if err != nil || req.UUID != u || req.Cmd != vless.CmdTCP || req.Destination.Addr.String() != "1.2.3.4" || req.Destination.Port != 443 {
		t.Fatalf("ipv4 parse mismatch: %+v err=%v", req, err)
	}

	// Domain + UDP
	raw = buildVLESSReq(u, nil, vless.CmdUDP, core.Destination{Host: "example.com", Port: 53})
	req, err = vless.ParseRequest(bytes.NewReader(raw))
	if err != nil || req.Cmd != vless.CmdUDP || req.Destination.Host != "example.com" || req.Destination.Port != 53 {
		t.Fatalf("domain parse mismatch: %+v err=%v", req, err)
	}

	// IPv6
	raw = buildVLESSReq(u, nil, vless.CmdTCP, core.Destination{
		Addr: netip.MustParseAddr("2001:db8::1"), Port: 8443,
	})
	req, err = vless.ParseRequest(bytes.NewReader(raw))
	if err != nil || req.Destination.Addr.String() != "2001:db8::1" || req.Destination.Port != 8443 {
		t.Fatalf("ipv6 parse mismatch: %+v err=%v", req, err)
	}

	// CmdMux 合法解析（后续由调用方关闭）
	raw = buildVLESSReq(u, nil, vless.CmdMux, core.Destination{})
	req, err = vless.ParseRequest(bytes.NewReader(raw))
	if err != nil || req.Cmd != vless.CmdMux {
		t.Fatalf("mux parse mismatch: %+v err=%v", req, err)
	}

	// 非法版本
	badVer := append([]byte{0x01}, raw[1:]...)
	if _, err := vless.ParseRequest(bytes.NewReader(badVer)); err == nil {
		t.Fatalf("expected error for bad version")
	}

	// 非法 cmd
	badCmd := buildVLESSReq(u, nil, 0x09, core.Destination{Addr: netip.MustParseAddr("1.1.1.1"), Port: 80})
	if _, err := vless.ParseRequest(bytes.NewReader(badCmd)); err == nil {
		t.Fatalf("expected error for bad cmd")
	}

	// 截断输入不 panic 且报错
	full := buildVLESSReq(u, []byte{1, 2, 3, 4}, vless.CmdTCP, core.Destination{Host: "example.com", Port: 443})
	for cut := 0; cut < len(full); cut++ {
		if _, err := vless.ParseRequest(bytes.NewReader(full[:cut])); err == nil {
			t.Fatalf("expected error for truncated input len=%d", cut)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	u, _ := vless.ParseUUID("11111111-2222-3333-4444-555555555555")
	f.Add(buildVLESSReq(u, nil, vless.CmdTCP, core.Destination{Addr: netip.MustParseAddr("1.2.3.4"), Port: 80}))
	f.Add(buildVLESSReq(u, []byte{1, 2, 3}, vless.CmdUDP, core.Destination{Host: "example.com", Port: 53}))
	f.Add(buildVLESSReq(u, nil, vless.CmdTCP, core.Destination{Addr: netip.MustParseAddr("::1"), Port: 443}))
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x01, 0x02})

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = vless.ParseRequest(bytes.NewReader(data))
	})
}

func startTCPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func startUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(b[:n], from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

type testLogWriter struct{ t *testing.T }

func (w *testLogWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", bytes.TrimSpace(p))
	return len(p), nil
}

func newTestVLESSInbound(t *testing.T, dest, sni, sid string, priv []byte, users []core.User) (*vless.Inbound, *stats.Stats, *tracker.Tracker) {
	t.Helper()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(&testLogWriter{t: t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	rt := router.New(out, tr, st, log)

	settings, _ := json.Marshal(wire.VLESSRealitySettings{
		Flow:        "",
		Dest:        dest,
		ServerNames: []string{sni},
		PrivateKey:  base64.RawURLEncoding.EncodeToString(priv),
		ShortIDs:    []string{sid},
		UDP:         true,
	})
	rawInb, err := vless.New(core.InboundConfig{
		Tag:      "vless-test",
		Protocol: wire.ProtoVLESSReality,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settings,
		Users:    users,
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new vless: %v", err)
	}
	return rawInb.(*vless.Inbound), st, tr
}

func TestVLESSMultiUserTCPUDPAndUpdateUsers(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	u1Str := "11111111-1111-4111-8111-111111111111"
	u2Str := "22222222-2222-4222-8222-222222222222"
	badStr := "33333333-3333-4333-8333-333333333333"
	u1, _ := vless.ParseUUID(u1Str)
	u2, _ := vless.ParseUUID(u2Str)
	uBad, _ := vless.ParseUUID(badStr)

	inb, st, _ := newTestVLESSInbound(t, "127.0.0.1:443", "example.com", "a1b2", priv.Bytes(), []core.User{
		{ID: 11, Name: "u1", UUID: u1Str},
		{ID: 22, Name: "u2", UUID: u2Str},
	})

	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)

	doTCP := func(uuid [16]byte, payload []byte) error {
		cli, srv := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.ServeVLESSConn(context.Background(), srv)
		}()
		defer func() { _ = cli.Close(); <-done }()
		_ = cli.SetDeadline(time.Now().Add(3 * time.Second))

		hdr := buildVLESSReq(uuid, nil, vless.CmdTCP, core.Destination{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()})
		if _, err := cli.Write(append(hdr, payload...)); err != nil {
			return err
		}
		respHdr := make([]byte, 2)
		if _, err := io.ReadFull(cli, respHdr); err != nil {
			return err
		}
		if respHdr[0] != 0 || respHdr[1] != 0 {
			t.Fatalf("unexpected vless resp hdr: %v", respHdr)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(cli, got); err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("tcp mismatch: got %q want %q", got, payload)
		}
		return nil
	}

	doUDP := func(uuid [16]byte, payload []byte) error {
		cli, srv := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.ServeVLESSConn(context.Background(), srv)
		}()
		defer func() { _ = cli.Close(); <-done }()
		_ = cli.SetDeadline(time.Now().Add(3 * time.Second))

		hdr := buildVLESSReq(uuid, nil, vless.CmdUDP, core.Destination{Addr: udpEcho.Addr(), Port: udpEcho.Port()})
		var lbuf [2]byte
		binary.BigEndian.PutUint16(lbuf[:], uint16(len(payload)))
		frame := append(hdr, lbuf[:]...)
		frame = append(frame, payload...)
		if _, err := cli.Write(frame); err != nil {
			return err
		}
		respHdr := make([]byte, 4) // 2B vless resp + 2B udp pkt len
		if _, err := io.ReadFull(cli, respHdr); err != nil {
			return err
		}
		plen := int(binary.BigEndian.Uint16(respHdr[2:4]))
		got := make([]byte, plen)
		if _, err := io.ReadFull(cli, got); err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("udp mismatch: got %q want %q", got, payload)
		}
		return nil
	}

	// 1. 双用户 TCP + 统计归属
	if err := doTCP(u1, bytes.Repeat([]byte("a"), 1000)); err != nil {
		t.Fatalf("u1 tcp: %v", err)
	}
	if err := doTCP(u2, bytes.Repeat([]byte("b"), 2000)); err != nil {
		t.Fatalf("u2 tcp: %v", err)
	}
	byUID := map[int64]stats.Item{}
	for _, it := range st.Snapshot() {
		byUID[it.UserID] = it
	}
	if byUID[11].Up != 1000 || byUID[11].Down != 1000 || byUID[22].Up != 2000 || byUID[22].Down != 2000 {
		t.Fatalf("tcp stats mismatch: %+v", byUID)
	}

	// 2. 双用户 UDP + 统计归属
	if err := doUDP(u1, []byte("udp-u1")); err != nil {
		t.Fatalf("u1 udp: %v", err)
	}
	if err := doUDP(u2, []byte("udp-u2-longer")); err != nil {
		t.Fatalf("u2 udp: %v", err)
	}
	uByUID := map[int64]stats.Item{}
	for _, it := range st.Snapshot() {
		uByUID[it.UserID] = it
	}
	if uByUID[11].Up != 6 || uByUID[11].Down != 6 || uByUID[22].Up != 13 || uByUID[22].Down != 13 {
		t.Fatalf("udp stats mismatch: %+v", uByUID)
	}

	// 3. 错误 UUID 被拒
	if err := doTCP(uBad, []byte("nope")); err == nil {
		t.Fatalf("expected bad UUID to be rejected")
	}

	// 4. UpdateUsers 移除 u1 后 u1 被拒、u2 正常
	if err := inb.UpdateUsers([]core.User{{ID: 22, Name: "u2", UUID: u2Str}}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	if err := doTCP(u1, []byte("removed")); err == nil {
		t.Fatalf("expected removed user u1 to be rejected")
	}
	if err := doTCP(u2, []byte("still-ok")); err != nil {
		t.Fatalf("expected remaining user u2 to work: %v", err)
	}
}

func startLocalTLSDest(t *testing.T, cn string) string {
	t.Helper()
	// 使用 CA + 叶证书两级 RSA-2048 链，使 Certificate 记录大于 Reality 伪造证书长度（避免负 padding）。
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"ZProxy Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"ZProxy Test"}},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				// 等待客户端发送请求后再回复，超时设长于 Reality 握手窗口避免提前关闭 target
				buf := make([]byte, 1024)
				_ = tc.SetReadDeadline(time.Now().Add(15 * time.Second))
				if _, err := tc.Read(buf); err != nil {
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func dialRealityClient(serverAddr, sni string, serverPub *ecdh.PublicKey, shortIDHex string) (net.Conn, error) {
	raw, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	uConn := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, utls.HelloChrome_120)
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}

	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	hello.Raw[38] = 32
	hello.SessionId[0] = 1 // protocol version
	hello.SessionId[1] = 8
	hello.SessionId[2] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:8], uint32(time.Now().Unix()))
	sidBytes, _ := hex.DecodeString(shortIDHex)
	copy(hello.SessionId[8:16], sidBytes)

	ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	authKey, err := ecdhe.ECDH(serverPub)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if _, err := hkdf.New(sha256.New, authKey, hello.Random[:20], []byte("REALITY")).Read(authKey); err != nil {
		_ = raw.Close()
		return nil, err
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	plain := make([]byte, 16)
	copy(plain, hello.SessionId[:16])
	copy(hello.Raw[39:71], make([]byte, 32))
	aead.Seal(hello.SessionId[:0], hello.Random[20:], plain, hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)

	if err := uConn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uConn, nil
}

func TestRealityHandshakeAndFallback(t *testing.T) {
	const destCN = "dest.local.test"
	destAddr := startLocalTLSDest(t, destCN)
	tcpEcho := startTCPEcho(t)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen x25519: %v", err)
	}
	u1Str := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	u1, _ := vless.ParseUUID(u1Str)

	inb, st, tr := newTestVLESSInbound(t, destAddr, destCN, "a1b2c3d4", priv.Bytes(), []core.User{
		{ID: 1, Name: "u1", UUID: u1Str},
	})
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("start vless reality: %v", err)
	}
	defer inb.Close()
	// 预置空 post-handshake 记录长度避免单元测试空等 5 秒探测窗口
	reality.GlobalPostHandshakeRecordsLens.Store(destAddr+" "+destCN+" 2", []int{})
	srvAddr := inb.Addr().String()

	// 1. 错误 shortId 走回落，拿到本地 dest 的真实证书，且不产生任何流量或 tracker 记录
	fbConn, err := dialRealityClient(srvAddr, destCN, priv.PublicKey(), "deadbeef")
	if err != nil {
		t.Fatalf("fallback dial failed: %v", err)
	}
	state := fbConn.(*utls.UConn).ConnectionState()
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0].Subject.CommonName != destCN {
		t.Fatalf("expected fallback dest cert CN=%q, got %+v", destCN, state.PeerCertificates)
	}
	_ = fbConn.Close()

	// 普通标准 TLS 客户端访问也走回落，拿到 dest 证书
	stdConn, err := tls.Dial("tcp", srvAddr, &tls.Config{
		ServerName:         destCN,
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("std tls fallback failed: %v", err)
	}
	if cn := stdConn.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != destCN {
		t.Fatalf("std tls fallback CN=%q, want %q", cn, destCN)
	}
	_ = stdConn.Close()

	if snap := st.Snapshot(); len(snap) != 0 {
		t.Fatalf("fallback should not count traffic, got %+v", snap)
	}
	if tr.Count() != 0 {
		t.Fatalf("fallback should not enter tracker, count=%d", tr.Count())
	}

	// 2. 正确 shortId 的 Reality 握手成功并通过 VLESS 完成 TCP 往返
	rConn, err := dialRealityClient(srvAddr, destCN, priv.PublicKey(), "a1b2c3d4")
	if err != nil {
		t.Fatalf("valid reality handshake failed: %v", err)
	}
	defer rConn.Close()
	_ = rConn.SetDeadline(time.Now().Add(3 * time.Second))

	payload := []byte("hello-vless-reality")
	hdr := buildVLESSReq(u1, nil, vless.CmdTCP, core.Destination{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()})
	if _, err := rConn.Write(append(hdr, payload...)); err != nil {
		t.Fatalf("write vless over reality: %v", err)
	}
	respHdr := make([]byte, 2)
	if _, err := io.ReadFull(rConn, respHdr); err != nil {
		t.Fatalf("read vless resp hdr: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(rConn, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
}
