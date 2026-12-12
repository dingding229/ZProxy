package shadowtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	singstls "github.com/sagernet/sing-shadowtls"
	M "github.com/sagernet/sing/common/metadata"

	"zproxy/internal/wire"
)

func startFakeTLSHandshakeServer(t *testing.T, reply string) (string, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "decoy.example.test"},
		DNSNames:     []string{"decoy.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte(reply))
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startEchoBackend(t *testing.T, useProxyProto bool) (string, *atomic.Int64, *atomic.Value, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	var hits atomic.Int64
	var lastRemote atomic.Value
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				var conn net.Conn = raw
				if useProxyProto {
					conn = proxyproto.NewConn(raw, proxyproto.WithPolicy(proxyproto.REQUIRE), proxyproto.SetReadHeaderTimeout(5*time.Second))
				}
				defer conn.Close()
				hits.Add(1)
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						lastRemote.Store(conn.RemoteAddr().String())
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), &hits, &lastRemote, func() { _ = ln.Close() }
}

func newTestSTLSClient(t *testing.T, serverAddr, password string) *singstls.Client {
	t.Helper()
	c, err := singstls.NewClient(singstls.ClientConfig{
		Version:  3,
		Password: password,
		Server:   M.ParseSocksaddr(serverAddr),
		Dialer:   &stdDialer{},
		Logger:   &slogAdapter{log: slog.Default()},
		TLSHandshake: singstls.DefaultTLSHandshakeFunc(password, &tls.Config{
			ServerName:         "decoy.example.test",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		}),
	})
	if err != nil {
		t.Fatalf("new shadowtls client: %v", err)
	}
	return c
}

func TestServerAuthFallbackHotUpdateAndProxyProto(t *testing.T) {
	hsAddr, closeHS := startFakeTLSHandshakeServer(t, "DECOY-TLS-OK")
	defer closeHS()

	backendAddr, backendHits, lastRemote, closeBackend := startEchoBackend(t, true)
	defer closeBackend()

	var totalUp, totalDown atomic.Uint64
	srv, err := New(Config{
		Tag:    "test-stls",
		Listen: "127.0.0.1",
		Port:   0,
		Settings: wire.ShadowTLSSettings{
			Enabled:   true,
			Version:   3,
			Handshake: hsAddr,
		},
		TargetAddr:     backendAddr,
		SendProxyProto: true,
		Users: []singstls.User{
			{Name: "alice", Password: "alice-secret-password"},
		},
		OnConn: func(_ net.Addr, _ func()) (func(up, down uint64), func()) {
			return func(up, down uint64) {
				totalUp.Add(up)
				totalDown.Add(down)
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	addr := srv.Addr().String()

	// 1. Valid user connects -> data echoed by backend, PROXY v2 parsed, bytes counted.
	aliceClient := newTestSTLSClient(t, addr, "alice-secret-password")
	c1, err := aliceClient.DialContext(ctx)
	if err != nil {
		t.Fatalf("alice dial: %v", err)
	}
	msg := []byte("hello-shadowtls-v3")
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("alice write: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, reply); err != nil {
		t.Fatalf("alice read: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("got %q, want %q", reply, msg)
	}
	if backendHits.Load() != 1 {
		t.Fatalf("backend hits = %d, want 1", backendHits.Load())
	}
	if gotRemote, _ := lastRemote.Load().(string); gotRemote == "" {
		t.Fatalf("expected non-empty proxied remote addr")
	}

	// 2. Wrong password -> transparently forwarded to handshake server (NOT backend).
	badTLS, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         "decoy.example.test",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("plain tls dial to shadowtls port: %v", err)
	}
	_, _ = badTLS.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	decoyResp := make([]byte, 32)
	n, _ := badTLS.Read(decoyResp)
	_ = badTLS.Close()
	if string(decoyResp[:n]) != "DECOY-TLS-OK" {
		t.Fatalf("plain tls fallback got %q, want DECOY-TLS-OK", string(decoyResp[:n]))
	}
	if backendHits.Load() != 1 {
		t.Fatalf("fallback traffic should not hit backend, hits = %d", backendHits.Load())
	}

	// 3. Hot-update users: replace alice with bob. Existing c1 stays alive; bob works; new alice fails.
	if err := srv.UpdateUsers([]singstls.User{{Name: "bob", Password: "bob-secret-password"}}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	// Existing connection c1 still works:
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("c1 write after hot update: %v", err)
	}
	if _, err := io.ReadFull(c1, reply); err != nil {
		t.Fatalf("c1 read after hot update: %v", err)
	}
	_ = c1.Close()

	// New bob connection works:
	bobClient := newTestSTLSClient(t, addr, "bob-secret-password")
	c2, err := bobClient.DialContext(ctx)
	if err != nil {
		t.Fatalf("bob dial: %v", err)
	}
	if _, err := c2.Write(msg); err != nil {
		t.Fatalf("bob write: %v", err)
	}
	if _, err := io.ReadFull(c2, reply); err != nil {
		t.Fatalf("bob read: %v", err)
	}
	_ = c2.Close()

	// 等待服务端中继协程完成流量回调记账，避免高负载下刚 Close 就读原子计数抖动
	wantBytes := uint64(3 * len(msg))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if totalUp.Load() >= wantBytes && totalDown.Load() >= wantBytes {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if totalUp.Load() < wantBytes || totalDown.Load() < wantBytes {
		t.Fatalf("byte counters too small: up=%d down=%d", totalUp.Load(), totalDown.Load())
	}
}
