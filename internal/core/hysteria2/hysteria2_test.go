package hysteria2_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	hyclient "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"

	"zproxy/internal/core"
	"zproxy/internal/core/hysteria2"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func generateSelfSignedCert(t *testing.T, cn string, serial int64) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certB := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyB := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certB), string(keyB)
}

func startTCPEchoServer(t *testing.T) string {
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
	return ln.Addr().String()
}

func startUDPEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

type salamanderConnFactory struct {
	psk []byte
}

func (f *salamanderConnFactory) New(_ net.Addr) (net.PacketConn, error) {
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	wrapped, err := obfs.WrapPacketConnSalamander(c, f.psk)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return wrapped, nil
}

func newTestEnv(t *testing.T, settings wire.Hysteria2Settings, users []core.User) (*hysteria2.Inbound, *tracker.Tracker, *stats.Stats, context.CancelFunc) {
	t.Helper()
	tr := tracker.New()
	st := stats.New()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := router.New(out, tr, st, log)

	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	inb, err := hysteria2.New(core.InboundConfig{
		Tag:      "hy2-test",
		Protocol: hysteria2.Protocol,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: raw,
		Users:    users,
	}, core.Env{
		Handler: r,
		Logger:  log,
	})
	if err != nil {
		t.Fatalf("hysteria2.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := inb.Start(ctx); err != nil {
		cancel()
		t.Fatalf("inb.Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = inb.Close()
	})
	return inb, tr, st, cancel
}

func dialHyClient(serverAddr net.Addr, auth, obfsPassword string) (hyclient.Client, *hyclient.HandshakeInfo, error) {
	cfg := &hyclient.Config{
		ServerAddr: serverAddr,
		Auth:       auth,
		TLSConfig: hyclient.TLSConfig{
			ServerName:         "hy2.test",
			InsecureSkipVerify: true,
		},
		QUICConfig: hyclient.QUICConfig{
			MaxIdleTimeout:  10 * time.Second,
			KeepAlivePeriod: 3 * time.Second,
		},
	}
	if obfsPassword != "" {
		cfg.ConnFactory = &salamanderConnFactory{psk: []byte(obfsPassword)}
	}
	return hyclient.NewClient(cfg)
}

func TestTwoUsersTCP1MiBAndUDPRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		obfs string
	}{
		{name: "no_obfs", obfs: ""},
		{name: "salamander_obfs", obfs: "salamander-test-psk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM := generateSelfSignedCert(t, "hy2.test", 1)
			users := []core.User{
				{ID: 101, Name: "alice", Password: "alice-password-1"},
				{ID: 202, Name: "bob", Password: "bob-password-2"},
			}
			inb, _, st, _ := newTestEnv(t, wire.Hysteria2Settings{
				CertPEM:               certPEM,
				KeyPEM:                keyPEM,
				ObfsPassword:          tc.obfs,
				UpMbps:                100,
				DownMbps:              100,
				IgnoreClientBandwidth: true,
				UDP:                   true,
			}, users)

			tcpEcho := startTCPEchoServer(t)
			udpEcho := startUDPEchoServer(t)

			const tcpBytes = 1024 * 1024 // 1 MiB
			const udpSmall = 512
			const udpLarge = 2000 // 大于典型 QUIC MTU，触发 Hysteria2 UDP 分片重组

			runUser := func(u core.User, fillByte byte) {
				cli, info, err := dialHyClient(inb.Addr(), u.Password, tc.obfs)
				if err != nil {
					t.Errorf("user %d dial failed: %v", u.ID, err)
					return
				}
				defer cli.Close()
				if !info.UDPEnabled {
					t.Errorf("user %d expected UDPEnabled=true", u.ID)
					return
				}

				// 1. TCP 往返 1 MiB
				conn, err := cli.TCP(tcpEcho)
				if err != nil {
					t.Errorf("user %d cli.TCP: %v", u.ID, err)
					return
				}
				payload := bytes.Repeat([]byte{fillByte}, tcpBytes)
				readDone := make(chan error, 1)
				go func() {
					got := make([]byte, tcpBytes)
					_, rerr := io.ReadFull(conn, got)
					if rerr == nil && !bytes.Equal(got, payload) {
						rerr = io.ErrUnexpectedEOF
					}
					readDone <- rerr
				}()
				if _, err := conn.Write(payload); err != nil {
					t.Errorf("user %d tcp write: %v", u.ID, err)
					_ = conn.Close()
					return
				}
				if err := <-readDone; err != nil {
					t.Errorf("user %d tcp read echo: %v", u.ID, err)
					_ = conn.Close()
					return
				}
				_ = conn.Close()

				// 2. UDP 往返（小包 + 分片大包）
				uconn, err := cli.UDP()
				if err != nil {
					t.Errorf("user %d cli.UDP: %v", u.ID, err)
					return
				}
				defer uconn.Close()

				for _, sz := range []int{udpSmall, udpLarge} {
					pkt := bytes.Repeat([]byte{fillByte ^ 0x55}, sz)
					if err := uconn.Send(pkt, udpEcho); err != nil {
						t.Errorf("user %d udp send(%d): %v", u.ID, sz, err)
						return
					}
					got, _, err := uconn.Receive()
					if err != nil {
						t.Errorf("user %d udp recv(%d): %v", u.ID, sz, err)
						return
					}
					if !bytes.Equal(got, pkt) {
						t.Errorf("user %d udp echo(%d) mismatch: got len %d", u.ID, sz, len(got))
						return
					}
				}
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); runUser(users[0], 'A') }()
			go func() { defer wg.Done(); runUser(users[1], 'B') }()
			wg.Wait()

			// 等待 router 计数落账
			expected := uint64(tcpBytes + udpSmall + udpLarge)
			byUser := make(map[int64]stats.Item)
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				for _, it := range st.Snapshot() {
					cur := byUser[it.UserID]
					cur.UserID = it.UserID
					cur.InboundTag = it.InboundTag
					cur.Up += it.Up
					cur.Down += it.Down
					byUser[it.UserID] = cur
				}
				if byUser[101].Up == expected && byUser[101].Down == expected &&
					byUser[202].Up == expected && byUser[202].Down == expected {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}

			for _, uid := range []int64{101, 202} {
				it := byUser[uid]
				if it.InboundTag != "hy2-test" {
					t.Fatalf("user %d inbound tag = %q, want hy2-test", uid, it.InboundTag)
				}
				if it.Up != expected || it.Down != expected {
					t.Fatalf("user %d traffic = (up=%d, down=%d), want (%d, %d)",
						uid, it.Up, it.Down, expected, expected)
				}
			}
		})
	}
}

func TestWrongPasswordRejectedAndUpdateUsersDisconnect(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedCert(t, "hy2.test", 2)
	u1 := core.User{ID: 1, Name: "keep", Password: "keep-password"}
	u2 := core.User{ID: 2, Name: "drop", Password: "drop-password"}
	inb, tr, _, _ := newTestEnv(t, wire.Hysteria2Settings{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		UDP:     true,
	}, []core.User{u1, u2})

	tcpEcho := startTCPEchoServer(t)

	// 1. 错误密码被拒
	if cli, _, err := dialHyClient(inb.Addr(), "wrong-password", ""); err == nil {
		_ = cli.Close()
		t.Fatalf("expected wrong password to be rejected")
	}

	// 2. 两个用户都建立持久 TCP 连接
	cli1, _, err := dialHyClient(inb.Addr(), u1.Password, "")
	if err != nil {
		t.Fatalf("u1 dial: %v", err)
	}
	defer cli1.Close()
	c1, err := cli1.TCP(tcpEcho)
	if err != nil {
		t.Fatalf("u1 tcp: %v", err)
	}
	defer c1.Close()

	cli2, _, err := dialHyClient(inb.Addr(), u2.Password, "")
	if err != nil {
		t.Fatalf("u2 dial: %v", err)
	}
	defer cli2.Close()
	c2, err := cli2.TCP(tcpEcho)
	if err != nil {
		t.Fatalf("u2 tcp: %v", err)
	}
	defer c2.Close()

	// 先各发一小段确认已建链并进入 tracker
	for _, c := range []net.Conn{c1, c2} {
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatalf("initial write: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("initial read: %v", err)
		}
	}

	// 3. UpdateUsers 移除 u2
	if err := inb.UpdateUsers([]core.User{u1}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	// u2 已有连接应被断开
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := c2.Read(buf); err == nil {
		t.Fatalf("expected u2 existing TCP conn to be closed after UpdateUsers")
	}

	// u2 在旧 QUIC 连接上新开流也应被拒
	if c2New, err := cli2.TCP(tcpEcho); err == nil {
		_ = c2New.Close()
		t.Fatalf("expected u2 new stream on old QUIC conn to be rejected")
	}

	// u2 新建 QUIC 连接应被拒
	if cli2New, _, err := dialHyClient(inb.Addr(), u2.Password, ""); err == nil {
		_ = cli2New.Close()
		t.Fatalf("expected u2 new QUIC conn to be rejected after UpdateUsers")
	}

	// u1 已有连接不受影响，可继续收发
	if _, err := c1.Write([]byte("still-alive")); err != nil {
		t.Fatalf("u1 write after UpdateUsers: %v", err)
	}
	got := make([]byte, len("still-alive"))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("u1 read after UpdateUsers: %v", err)
	}
	if string(got) != "still-alive" {
		t.Fatalf("u1 echo = %q, want still-alive", got)
	}

	// 确认 tracker 中不再有 u2 的连接
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(tr.List(u2.ID)) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := tr.List(u2.ID); len(got) != 0 {
		t.Fatalf("expected 0 tracked conns for u2, got %d", len(got))
	}
}

func TestTrackerKillAndGoroutineRecovery(t *testing.T) {
	// 基线 goroutine 数：在启动 inbound 与 client 之前采集，
	// 关闭所有连接、client 与 inbound 后应回落到 baseline + 2 以内。
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	certPEM, keyPEM := generateSelfSignedCert(t, "hy2.test", 3)
	u := core.User{ID: 7, Name: "killme", Password: "killme-password"}

	tr := tracker.New()
	st := stats.New()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := router.New(out, tr, st, log)

	raw, _ := json.Marshal(wire.Hysteria2Settings{CertPEM: certPEM, KeyPEM: keyPEM, UDP: true})
	inb, err := hysteria2.New(core.InboundConfig{
		Tag:      "hy2-kill",
		Protocol: hysteria2.Protocol,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: raw,
		Users:    []core.User{u},
	}, core.Env{Handler: r, Logger: log})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := inb.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}

	// 建一个记录远端关闭事件的 TCP 服务器
	remoteClosed := make(chan struct{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
		remoteClosed <- struct{}{}
	}()

	cli, _, err := dialHyClient(inb.Addr(), u.Password, "")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn, err := cli.TCP(ln.Addr().String())
	if err != nil {
		t.Fatalf("cli.TCP: %v", err)
	}

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	// 等待连接出现在 tracker 中
	var conns []tracker.Info
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conns = tr.List(u.ID)
		if len(conns) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(conns) != 1 {
		t.Fatalf("expected 1 tracked conn, got %d", len(conns))
	}

	// 通过 tracker 强断连接
	killed := tr.Kill(conns[0].ID)
	if killed != 1 {
		t.Fatalf("Kill = %d, want 1", killed)
	}

	// 验证客户端侧结束
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatalf("expected client conn read to fail after tracker.Kill")
	}
	_ = conn.Close()

	// 验证远端侧结束
	select {
	case <-remoteClosed:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected remote server conn to close after tracker.Kill")
	}

	// 验证 tracker 计数归零
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tr.Count() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tr.Count() != 0 {
		t.Fatalf("tracker.Count = %d, want 0", tr.Count())
	}

	// 关闭 client、listener、inbound，验证 goroutine 数回落
	_ = cli.Close()
	_ = ln.Close()
	cancel()
	_ = inb.Close()

	// 判定方法：等待最多 5 秒（覆盖 quic-go 内部定时清理），期望 NumGoroutine <= baseline + 2
	const tolerance = 2
	var after int
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		after = runtime.NumGoroutine()
		if after <= baseline+tolerance {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if after > baseline+tolerance {
		t.Fatalf("goroutine leak: baseline=%d, after=%d (tolerance +%d)", baseline, after, tolerance)
	}
	t.Logf("goroutine recovery OK: baseline=%d, after=%d", baseline, after)
}

func TestHotCertReloadWithoutRestart(t *testing.T) {
	cert1, key1 := generateSelfSignedCert(t, "cert1.hy2.test", 1001)
	cert2, key2 := generateSelfSignedCert(t, "cert2.hy2.test", 2002)
	u := core.User{ID: 1, Name: "u1", Password: "p1"}

	inb, _, _, _ := newTestEnv(t, wire.Hysteria2Settings{
		CertPEM: cert1,
		KeyPEM:  key1,
		UDP:     true,
	}, []core.User{u})

	getPeerSerial := func() int64 {
		var serial int64
		cfg := &hyclient.Config{
			ServerAddr: inb.Addr(),
			Auth:       u.Password,
			TLSConfig: hyclient.TLSConfig{
				ServerName:         "hy2.test",
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					c, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return err
					}
					serial = c.SerialNumber.Int64()
					return nil
				},
			},
		}
		cli, _, err := hyclient.NewClient(cfg)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = cli.Close()
		return serial
	}

	if got := getPeerSerial(); got != 1001 {
		t.Fatalf("initial cert serial = %d, want 1001", got)
	}
	if err := inb.UpdateCertificate(cert2, key2); err != nil {
		t.Fatalf("UpdateCertificate: %v", err)
	}
	if got := getPeerSerial(); got != 2002 {
		t.Fatalf("reloaded cert serial = %d, want 2002", got)
	}
}

func TestUDPDisabledRejected(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedCert(t, "hy2.test", 9)
	u := core.User{ID: 9, Name: "noudp", Password: "noudp-password"}
	inb, _, _, _ := newTestEnv(t, wire.Hysteria2Settings{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		UDP:     false,
	}, []core.User{u})

	cli, info, err := dialHyClient(inb.Addr(), u.Password, "")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.Close()
	if info.UDPEnabled {
		t.Fatalf("expected UDPEnabled=false when UDP=false")
	}
	if uconn, err := cli.UDP(); err == nil {
		_ = uconn.Close()
		t.Fatalf("expected cli.UDP() to fail when UDP=false")
	}
}
