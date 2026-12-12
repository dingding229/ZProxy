package xout

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/core/xray"
	"zproxy/internal/wire"
)

func TestXout_VLESS_Plain_And_Reality(t *testing.T) {
	xray.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	// Start local echo TCP server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)
	uuid := "11111111-1111-4111-8111-111111111111"

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	// Local TLS 1.3 decoy for REALITY test (independent of external network)
	dKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "decoy.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"decoy.local"},
	}
	dDER, _ := x509.CreateCertificate(rand.Reader, dTmpl, dTmpl, &dKey.PublicKey, dKey)
	dKeyDER, _ := x509.MarshalECPrivateKey(dKey)
	dCert, _ := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: dDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: dKeyDER}),
	)
	decoyLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{dCert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer decoyLn.Close()
	go func() {
		for {
			c, err := decoyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	decoyAddr := decoyLn.Addr().String()

	cases := []struct {
		name string
		flow string
		sec  wire.SecuritySettings
		csec wire.ClientSecurity
	}{
		{
			name: "vless-plain",
			flow: "",
			sec:  wire.SecuritySettings{Type: "none"},
			csec: wire.ClientSecurity{Type: "none"},
		},
		{
			name: "vless-reality-noflow",
			flow: "",
			sec: wire.SecuritySettings{
				Type: "reality",
				Reality: &wire.RealitySettings{
					Dest:        decoyAddr,
					ServerNames: []string{"decoy.local"},
					PrivateKey:  privB64,
					ShortIDs:    []string{"a1b2c3d4"},
				},
			},
			csec: wire.ClientSecurity{
				Type:        "reality",
				ServerName:  "decoy.local",
				PublicKey:   pubB64,
				ShortID:     "a1b2c3d4",
				Fingerprint: "chrome",
			},
		},
		{
			name: "vless-reality-vision",
			flow: "xtls-rprx-vision",
			sec: wire.SecuritySettings{
				Type: "reality",
				Reality: &wire.RealitySettings{
					Dest:        decoyAddr,
					ServerNames: []string{"decoy.local"},
					PrivateKey:  privB64,
					ShortIDs:    []string{"a1b2c3d4"},
				},
			},
			csec: wire.ClientSecurity{
				Type:        "reality",
				ServerName:  "decoy.local",
				PublicKey:   pubB64,
				ShortID:     "a1b2c3d4",
				Fingerprint: "chrome",
			},
		},
	}

	pool, err := NewPool()
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if raceEnabled && tc.flow == "xtls-rprx-vision" {
				t.Skip("upstream xray-core vless/outbound Vision uses unsafe pointer arithmetic flagged by -race checkptr")
			}
			tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			inbPort := tmpLn.Addr().(*net.TCPAddr).Port
			_ = tmpLn.Close()

			r := router.New(direct.New(direct.Config{}), tracker.New(), stats.New(), nil)
			settingsRaw, _ := json.Marshal(wire.VLESSSettings{
				Flow:       tc.flow,
				Decryption: "none",
				UDP:        true,
				Transport:  wire.TransportSettings{Type: "tcp"},
				Security:   tc.sec,
			})
			inb, err := core.NewInbound(core.InboundConfig{
				Tag:      "in-" + tc.name,
				Protocol: wire.ProtoVLESS,
				Listen:   "127.0.0.1",
				Port:     inbPort,
				Settings: settingsRaw,
				Users:    []core.User{{ID: 1, UUID: uuid}},
			}, core.Env{Handler: r})
			if err != nil {
				t.Fatalf("NewInbound: %v", err)
			}
			if err := inb.Start(context.Background()); err != nil {
				t.Fatalf("inb.Start: %v", err)
			}
			defer inb.Close()
			if tc.sec.Type == "reality" {
				// reality v26.7.28 probes decoy post-handshake record lengths asynchronously on first start
				time.Sleep(1200 * time.Millisecond)
			}

			ob, err := pool.AddNode("out-"+tc.name, wire.NodeOutboundSettings{
				Protocol:  wire.ProtoVLESS,
				Server:    "127.0.0.1",
				Port:      inbPort,
				UUID:      uuid,
				Flow:      tc.flow,
				Transport: wire.TransportSettings{Type: "tcp"},
				Security:  tc.csec,
			})
			if err != nil {
				t.Fatalf("AddNode: %v", err)
			}
			defer ob.Close()

			// 高负载 / -race 下 REALITY 首次探测与握手可能较慢，放宽单次超时并在瞬时 EOF 时重试。
			var lastErr error
			for attempt := 0; attempt < 3; attempt++ {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				conn, err := ob.DialTCP(ctx, core.Destination{Host: "127.0.0.1", Port: uint16(echoAddr.Port)})
				if err != nil {
					cancel()
					lastErr = fmt.Errorf("DialTCP: %w", err)
					time.Sleep(500 * time.Millisecond)
					continue
				}
				msg := []byte("hello-" + tc.name)
				if _, err := conn.Write(msg); err != nil {
					_ = conn.Close()
					cancel()
					lastErr = fmt.Errorf("Write: %w", err)
					time.Sleep(500 * time.Millisecond)
					continue
				}
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, buf); err != nil {
					_ = conn.Close()
					cancel()
					lastErr = fmt.Errorf("ReadFull: %w", err)
					time.Sleep(500 * time.Millisecond)
					continue
				}
				_ = conn.Close()
				cancel()
				if string(buf) != string(msg) {
					t.Fatalf("got %q, want %q", string(buf), string(msg))
				}
				lastErr = nil
				break
			}
			if lastErr != nil {
				t.Fatalf("%v", lastErr)
			}
		})
	}
}
