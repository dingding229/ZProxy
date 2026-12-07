package manager

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/wire"
)

func TestWireGuard_InvalidKeysDoNotPanic(t *testing.T) {
	mgr := New(direct.New(direct.Config{}), nil)
	defer mgr.Close()

	valid32 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cases := []struct {
		name string
		cfg  wire.WireGuardOutboundSettings
	}{
		{
			name: "invalid base64 secret_key",
			cfg: wire.WireGuardOutboundSettings{
				SecretKey:     "!!!not-base64!!!",
				PeerPublicKey: valid32,
				Endpoint:      "127.0.0.1:51820",
				Address:       []string{"10.0.0.2/32"},
			},
		},
		{
			name: "wrong length secret_key (16 bytes)",
			cfg: wire.WireGuardOutboundSettings{
				SecretKey:     base64.StdEncoding.EncodeToString(make([]byte, 16)),
				PeerPublicKey: valid32,
				Endpoint:      "127.0.0.1:51820",
				Address:       []string{"10.0.0.2/32"},
			},
		},
		{
			name: "wrong length peer_public_key",
			cfg: wire.WireGuardOutboundSettings{
				SecretKey:     valid32,
				PeerPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 10)),
				Endpoint:      "127.0.0.1:51820",
				Address:       []string{"10.0.0.2/32"},
			},
		},
		{
			name: "missing endpoint",
			cfg: wire.WireGuardOutboundSettings{
				SecretKey:     valid32,
				PeerPublicKey: valid32,
				Address:       []string{"10.0.0.2/32"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.cfg)
			err := mgr.Apply([]wire.OutboundItem{
				{Tag: "out-wg", Type: wire.OutboundTypeWireGuard, Settings: raw},
			}, wire.OutboundSpec{})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func startEchoHTTPConnect(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		target, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = target.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hj.Hijack()
		if err != nil {
			_ = target.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer target.Close()
			defer clientConn.Close()
			_, _ = io.Copy(target, clientConn)
		}()
		go func() {
			defer target.Close()
			defer clientConn.Close()
			_, _ = io.Copy(clientConn, target)
		}()
	}))
	t.Cleanup(srv.Close)
	return srv, srv.Listener.Addr().String()
}

func startEchoTCP(t *testing.T, prefix string) core.Destination {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				buf := make([]byte, 1024)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(append([]byte(prefix), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(pStr)
	return core.Destination{Host: h, Port: uint16(port)}
}

func TestHotReload_DoesNotBreakActiveConnections(t *testing.T) {
	echoA := startEchoTCP(t, "A:")
	echoB := startEchoTCP(t, "B:")
	_, proxy1 := startEchoHTTPConnect(t)
	_, proxy2 := startEchoHTTPConnect(t)

	h1, p1, _ := net.SplitHostPort(proxy1)
	h2, p2, _ := net.SplitHostPort(proxy2)
	port1, _ := strconv.Atoi(p1)
	port2, _ := strconv.Atoi(p2)

	cfg1, _ := json.Marshal(wire.HTTPOutboundSettings{Server: h1, Port: port1})
	cfg2, _ := json.Marshal(wire.HTTPOutboundSettings{Server: h2, Port: port2})

	mgr := New(direct.New(direct.Config{}), nil)
	defer mgr.Close()

	if err := mgr.Apply([]wire.OutboundItem{
		{Tag: "out-a", Type: wire.OutboundTypeHTTP, Settings: cfg1},
		{Tag: "out-b", Type: wire.OutboundTypeHTTP, Settings: cfg2},
	}, wire.OutboundSpec{}); err != nil {
		t.Fatalf("Apply initial: %v", err)
	}

	obA, relA, ok := mgr.Acquire("out-a")
	if !ok {
		t.Fatal("out-a missing")
	}
	defer relA()
	connA, err := obA.DialTCP(context.Background(), echoA)
	if err != nil {
		t.Fatalf("DialTCP out-a: %v", err)
	}
	defer connA.Close()

	// 1. Modify out-b while connA is open -> connA must stay alive.
	if err := mgr.Apply([]wire.OutboundItem{
		{Tag: "out-a", Type: wire.OutboundTypeHTTP, Settings: cfg1},
		{Tag: "out-b", Type: wire.OutboundTypeHTTP, Settings: cfg1},
	}, wire.OutboundSpec{}); err != nil {
		t.Fatalf("Apply update out-b: %v", err)
	}
	if _, err := connA.Write([]byte("ping1")); err != nil {
		t.Fatalf("write connA after out-b update: %v", err)
	}
	buf := make([]byte, 32)
	n, err := connA.Read(buf)
	if err != nil || string(buf[:n]) != "A:ping1" {
		t.Fatalf("read connA = %q, %v", string(buf[:n]), err)
	}

	// 2. Modify out-a itself -> existing connA must continue working, new dials use new config.
	if err := mgr.Apply([]wire.OutboundItem{
		{Tag: "out-a", Type: wire.OutboundTypeHTTP, Settings: cfg2},
	}, wire.OutboundSpec{}); err != nil {
		t.Fatalf("Apply update out-a: %v", err)
	}
	if _, err := connA.Write([]byte("ping2")); err != nil {
		t.Fatalf("write connA after out-a update: %v", err)
	}
	n, err = connA.Read(buf)
	if err != nil || string(buf[:n]) != "A:ping2" {
		t.Fatalf("read connA after out-a update = %q, %v", string(buf[:n]), err)
	}

	// New connection on out-a works through new config.
	obANew, relANew, ok := mgr.Acquire("out-a")
	if !ok {
		t.Fatal("out-a missing after reload")
	}
	defer relANew()
	connANew, err := obANew.DialTCP(context.Background(), echoB)
	if err != nil {
		t.Fatalf("DialTCP new out-a: %v", err)
	}
	defer connANew.Close()
	if _, err := connANew.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	n, err = connANew.Read(buf)
	if err != nil || string(buf[:n]) != "B:hello" {
		t.Fatalf("new conn = %q, %v", string(buf[:n]), err)
	}

	// Concurrent Get + HealthSnapshot stress for -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, rel, ok := mgr.Acquire("out-a")
				if ok {
					rel()
				}
				_ = mgr.HealthSnapshot(context.Background())
			}
		}()
	}
	wg.Wait()
}
