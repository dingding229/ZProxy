package xray_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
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

	xraydisp "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport/internet"
	xraygrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/reality"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	xrayws "github.com/xtls/xray-core/transport/internet/websocket"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	_ "zproxy/internal/core/xray"
	"zproxy/internal/wire"
)

const (
	testUUID1 = "11111111-2222-4333-8444-555555555555"
	testUUID2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	testPass1 = "secret-pass-user-1"
	testPass2 = "secret-pass-user-2"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

var (
	testCertPinsMu sync.Mutex
	testCertPins   [][]byte
)

func recordTestCertPin(der []byte) {
	sum := sha256.Sum256(der)
	pin := make([]byte, len(sum))
	copy(pin, sum[:])
	testCertPinsMu.Lock()
	testCertPins = append(testCertPins, pin)
	testCertPinsMu.Unlock()
}

func getTestCertPins() [][]byte {
	testCertPinsMu.Lock()
	defer testCertPinsMu.Unlock()
	out := make([][]byte, len(testCertPins))
	copy(out, testCertPins)
	return out
}

func generateSelfSignedCert(t *testing.T, dnsName string) (certPEM, keyPEM string, tlsCert tls.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	recordTestCertPin(der)
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err = tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		t.Fatalf("load x509 keypair: %v", err)
	}
	return string(certBytes), string(keyBytes), tlsCert
}

func startTLSDecoy(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("start tls decoy: %v", err)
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
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTCPEcho(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start tcp echo: %v", err)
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
	return ln.Addr().(*net.TCPAddr)
}

func startUDPEcho(t *testing.T, prefix string) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte(prefix), buf[:n]...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func generateRealityKeypair(t *testing.T) (privB64 string, pubBytes []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519 keygen: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), key.PublicKey().Bytes()
}

type testStack struct {
	tracker *tracker.Tracker
	stats   *stats.Stats
	router  *router.Router
	env     core.Env
}

func newTestStack() *testStack {
	tr := tracker.New()
	st := stats.New()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	lg := discardLogger()
	rt := router.New(out, tr, st, lg)
	return &testStack{
		tracker: tr,
		stats:   st,
		router:  rt,
		env:     core.Env{Handler: rt, Logger: lg},
	}
}

func buildClientStream(tr wire.TransportSettings, secType, serverName string, pubKey, shortID []byte) *internet.StreamConfig {
	sc := &internet.StreamConfig{}
	switch tr.Type {
	case "", "tcp":
		sc.ProtocolName = "tcp"
	case "ws":
		sc.ProtocolName = "websocket"
		sc.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: "websocket",
			Settings: serial.ToTypedMessage(&xrayws.Config{
				Path: tr.Path,
				Host: tr.Host,
			}),
		}}
	case "grpc":
		sc.ProtocolName = "grpc"
		sc.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: "grpc",
			Settings: serial.ToTypedMessage(&xraygrpc.Config{
				ServiceName: tr.ServiceName,
			}),
		}}
	}
	switch secType {
	case "tls":
		tc := &xraytls.Config{
			ServerName:           serverName,
			PinnedPeerCertSha256: getTestCertPins(),
		}
		sc.SecurityType = serial.GetMessageType(tc)
		sc.SecuritySettings = []*serial.TypedMessage{serial.ToTypedMessage(tc)}
	case "reality":
		rc := &reality.Config{
			ServerName:  serverName,
			PublicKey:   pubKey,
			ShortId:     shortID,
			Fingerprint: "chrome",
		}
		sc.SecurityType = serial.GetMessageType(rc)
		sc.SecuritySettings = []*serial.TypedMessage{serial.ToTypedMessage(rc)}
	}
	return sc
}

func startClientInstance(t *testing.T, outCfg *xraycore.OutboundHandlerConfig) *xraycore.Instance {
	t.Helper()
	inst, err := xraycore.New(&xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&xraydisp.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*xraycore.OutboundHandlerConfig{outCfg},
	})
	if err != nil {
		t.Fatalf("create xray client: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("start xray client: %v", err)
	}
	return inst
}

func startXrayClient(t *testing.T, proto string, port int, cred, flow, ssMethod string, tr wire.TransportSettings, secType, serverName string, pubKey, shortID []byte) *xraycore.Instance {
	t.Helper()
	streamCfg := buildClientStream(tr, secType, serverName, pubKey, shortID)
	ep := &protocol.ServerEndpoint{
		Address: xraynet.NewIPOrDomain(xraynet.ParseAddress("127.0.0.1")),
		Port:    uint32(port),
	}
	var proxySettings *serial.TypedMessage
	switch proto {
	case wire.ProtoVLESS:
		ep.User = &protocol.User{
			Account: serial.ToTypedMessage(&vless.Account{
				Id:         cred,
				Flow:       flow,
				Encryption: "none",
			}),
		}
		proxySettings = serial.ToTypedMessage(&vlessoutbound.Config{Vnext: ep})
	case wire.ProtoTrojan:
		ep.User = &protocol.User{
			Account: serial.ToTypedMessage(&trojan.Account{Password: cred}),
		}
		proxySettings = serial.ToTypedMessage(&trojan.ClientConfig{Server: ep})
	case wire.ProtoVMess:
		ep.User = &protocol.User{
			Account: serial.ToTypedMessage(&vmess.Account{
				Id: cred,
				SecuritySettings: &protocol.SecurityConfig{
					Type: protocol.SecurityType_AUTO,
				},
			}),
		}
		proxySettings = serial.ToTypedMessage(&vmessoutbound.Config{Receiver: ep})
	case wire.ProtoShadowsocks:
		cipher := shadowsocks.CipherType_AES_256_GCM
		switch ssMethod {
		case "aes-128-gcm":
			cipher = shadowsocks.CipherType_AES_128_GCM
		case "chacha20-ietf-poly1305":
			cipher = shadowsocks.CipherType_CHACHA20_POLY1305
		}
		ep.User = &protocol.User{
			Account: serial.ToTypedMessage(&shadowsocks.Account{
				Password:   cred,
				CipherType: cipher,
			}),
		}
		proxySettings = serial.ToTypedMessage(&shadowsocks.ClientConfig{Server: ep})
	default:
		t.Fatalf("unsupported client proto %q", proto)
	}

	return startClientInstance(t, &xraycore.OutboundHandlerConfig{
		Tag: "proxy",
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
			StreamSettings: streamCfg,
		}),
		ProxySettings: proxySettings,
	})
}

func verifyTCPRoundTrip(t *testing.T, client *xraycore.Instance, echoAddr *net.TCPAddr, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dest := xraynet.TCPDestination(xraynet.IPAddress(echoAddr.IP), xraynet.Port(echoAddr.Port))
	conn, err := xraycore.Dial(ctx, client, dest)
	if err != nil {
		t.Fatalf("xray dial tcp: %v", err)
	}
	defer conn.Close()

	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	initSize := min(1024, size)
	if _, err := conn.Write(payload[:initSize]); err != nil {
		t.Fatalf("write init: %v", err)
	}
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got[:initSize]); err != nil {
		t.Fatalf("read init: %v", err)
	}

	if size > initSize {
		errCh := make(chan error, 1)
		go func() {
			const chunkSize = 16 * 1024
			for off := initSize; off < len(payload); off += chunkSize {
				end := min(off+chunkSize, len(payload))
				if _, err := conn.Write(payload[off:end]); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}()
		if _, err := io.ReadFull(conn, got[initSize:]); err != nil {
			t.Fatalf("read body: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("write body: %v", err)
		}
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echoed payload mismatch")
	}
}

func verifyUDPRoundTripTwoTargets(t *testing.T, client *xraycore.Instance, udp1, udp2 *net.UDPAddr) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pc, err := xraycore.DialUDP(ctx, client)
	if err != nil {
		t.Fatalf("xray DialUDP: %v", err)
	}
	defer pc.Close()

	buf := make([]byte, 2048)

	msg1 := []byte("hello-udp-1")
	if _, err := pc.WriteTo(msg1, udp1); err != nil {
		t.Fatalf("WriteTo udp1: %v", err)
	}
	n, from1, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom udp1: %v", err)
	}
	if got := string(buf[:n]); got != "S1:"+string(msg1) {
		t.Fatalf("udp1 reply = %q, want %q", got, "S1:"+string(msg1))
	}
	if from1.String() != udp1.String() {
		t.Fatalf("udp1 from = %s, want %s", from1.String(), udp1.String())
	}

	msg2 := []byte("hello-udp-2")
	if _, err := pc.WriteTo(msg2, udp2); err != nil {
		t.Fatalf("WriteTo udp2: %v", err)
	}
	n, from2, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom udp2: %v", err)
	}
	if got := string(buf[:n]); got != "S2:"+string(msg2) {
		t.Fatalf("udp2 reply = %q, want %q", got, "S2:"+string(msg2))
	}
	if from2.String() != udp2.String() {
		t.Fatalf("udp2 from = %s, want %s", from2.String(), udp2.String())
	}
}

func assertUserTraffic(t *testing.T, st *stats.Stats, userID int64, inboundTag string, minUp, minDown uint64) {
	t.Helper()
	var totalUp, totalDown uint64
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		for _, it := range st.Snapshot() {
			if it.UserID == userID && it.InboundTag == inboundTag {
				totalUp += it.Up
				totalDown += it.Down
			}
		}
		if totalUp >= minUp && totalDown >= minDown {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats for user=%d tag=%s too small: up=%d down=%d (want >= %d / %d)",
				userID, inboundTag, totalUp, totalDown, minUp, minDown)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func TestXrayProtocolMatrix(t *testing.T) {
	certPEM, keyPEM, decoyCert := generateSelfSignedCert(t, "example.com")
	decoyAddr := startTLSDecoy(t, decoyCert)
	privB64, pubKey := generateRealityKeypair(t)
	shortIDHex := "01020304"
	shortIDBytes, _ := hex.DecodeString(shortIDHex)
	echoAddr := startTCPEcho(t)
	udp1 := startUDPEcho(t, "S1:")
	udp2 := startUDPEcho(t, "S2:")

	tlsSec := wire.SecuritySettings{Type: "tls", CertPEM: certPEM, KeyPEM: keyPEM}
	realitySec := wire.SecuritySettings{
		Type: "reality",
		Reality: &wire.RealitySettings{
			Dest:        decoyAddr,
			ServerNames: []string{"example.com"},
			PrivateKey:  privB64,
			ShortIDs:    []string{shortIDHex},
		},
	}
	noneSec := wire.SecuritySettings{Type: "none"}

	type matrixCase struct {
		name      string
		proto     string
		settings  any
		transport wire.TransportSettings
		secType   string
		flow      string
		ssMethod  string
		testUDP   bool
		tcpSize   int
	}

	cases := []matrixCase{
		{
			name:      "vless-tcp-reality",
			proto:     wire.ProtoVLESS,
			settings:  wire.VLESSSettings{Flow: "", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "reality",
			testUDP:   true,
			tcpSize:   256 * 1024,
		},
		{
			name:      "vless-tcp-reality-vision",
			proto:     wire.ProtoVLESS,
			settings:  wire.VLESSSettings{Flow: "xtls-rprx-vision", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "reality",
			flow:      "xtls-rprx-vision",
			testUDP:   true,
			tcpSize:   256 * 1024,
		},
		{
			name:      "vless-tcp-tls",
			proto:     wire.ProtoVLESS,
			settings:  wire.VLESSSettings{Flow: "", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "tls",
			tcpSize:   64 * 1024,
		},
		{
			name:      "vless-tcp-tls-vision",
			proto:     wire.ProtoVLESS,
			settings:  wire.VLESSSettings{Flow: "xtls-rprx-vision", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "tls",
			flow:      "xtls-rprx-vision",
			tcpSize:   64 * 1024,
		},
		{
			name:      "vless-ws-tls",
			proto:     wire.ProtoVLESS,
			settings:  wire.VLESSSettings{Flow: "", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "ws", Path: "/vless-ws", Host: "example.com"}, Security: tlsSec},
			transport: wire.TransportSettings{Type: "ws", Path: "/vless-ws", Host: "example.com"},
			secType:   "tls",
			tcpSize:   64 * 1024,
		},
		{
			name:      "vless-grpc-reality",
			proto:     wire.ProtoVLESS,
			settings:  wire.VLESSSettings{Flow: "", Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "grpc", ServiceName: "vlessGrpc"}, Security: realitySec},
			transport: wire.TransportSettings{Type: "grpc", ServiceName: "vlessGrpc"},
			secType:   "reality",
			tcpSize:   64 * 1024,
		},
		{
			name:      "trojan-tcp-tls",
			proto:     wire.ProtoTrojan,
			settings:  wire.TrojanSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "tls",
			testUDP:   true,
			tcpSize:   256 * 1024,
		},
		{
			name:      "trojan-tcp-reality",
			proto:     wire.ProtoTrojan,
			settings:  wire.TrojanSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "reality",
			tcpSize:   64 * 1024,
		},
		{
			name:      "trojan-grpc-reality",
			proto:     wire.ProtoTrojan,
			settings:  wire.TrojanSettings{UDP: true, Transport: wire.TransportSettings{Type: "grpc", ServiceName: "trojanGrpc"}, Security: realitySec},
			transport: wire.TransportSettings{Type: "grpc", ServiceName: "trojanGrpc"},
			secType:   "reality",
			tcpSize:   64 * 1024,
		},
		{
			name:      "vmess-tcp-none",
			proto:     wire.ProtoVMess,
			settings:  wire.VMessSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: noneSec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "none",
			testUDP:   true,
			tcpSize:   64 * 1024,
		},
		{
			name:      "vmess-tcp-tls",
			proto:     wire.ProtoVMess,
			settings:  wire.VMessSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "tls",
			tcpSize:   64 * 1024,
		},
		{
			name:      "vmess-ws-none",
			proto:     wire.ProtoVMess,
			settings:  wire.VMessSettings{UDP: true, Transport: wire.TransportSettings{Type: "ws", Path: "/vmess"}, Security: noneSec},
			transport: wire.TransportSettings{Type: "ws", Path: "/vmess"},
			secType:   "none",
			tcpSize:   64 * 1024,
		},
		{
			name:      "vmess-ws-tls",
			proto:     wire.ProtoVMess,
			settings:  wire.VMessSettings{UDP: true, Transport: wire.TransportSettings{Type: "ws", Path: "/vmess-tls", Host: "example.com"}, Security: tlsSec},
			transport: wire.TransportSettings{Type: "ws", Path: "/vmess-tls", Host: "example.com"},
			secType:   "tls",
			tcpSize:   64 * 1024,
		},
		{
			name:      "ss-aes-128-gcm",
			proto:     wire.ProtoShadowsocks,
			settings:  wire.ShadowsocksSettings{Method: "aes-128-gcm", UDP: true},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "none",
			ssMethod:  "aes-128-gcm",
			tcpSize:   64 * 1024,
		},
		{
			name:      "ss-aes-256-gcm",
			proto:     wire.ProtoShadowsocks,
			settings:  wire.ShadowsocksSettings{Method: "aes-256-gcm", UDP: true},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "none",
			ssMethod:  "aes-256-gcm",
			testUDP:   true,
			tcpSize:   64 * 1024,
		},
		{
			name:      "ss-chacha20-ietf-poly1305",
			proto:     wire.ProtoShadowsocks,
			settings:  wire.ShadowsocksSettings{Method: "chacha20-ietf-poly1305", UDP: true},
			transport: wire.TransportSettings{Type: "tcp"},
			secType:   "none",
			ssMethod:  "chacha20-ietf-poly1305",
			testUDP:   true,
			tcpSize:   64 * 1024,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if raceEnabled && tc.flow == "xtls-rprx-vision" {
				t.Skip("upstream xray-core Vision triggers checkptr and non-atomic TrafficState race under -race")
			}
			stack := newTestStack()
			port := freeTCPPort(t)
			uid := int64(200 + idx)

			inb, err := core.NewInbound(core.InboundConfig{
				Tag:      tc.name,
				Protocol: tc.proto,
				Listen:   "127.0.0.1",
				Port:     port,
				Settings: mustJSON(t, tc.settings),
				Users: []core.User{
					{ID: uid, UUID: testUUID1, Password: testPass1},
					{ID: uid + 1000, UUID: testUUID2, Password: testPass2},
				},
			}, stack.env)
			if err != nil {
				t.Fatalf("core.NewInbound: %v", err)
			}
			if err := inb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer func() { _ = inb.Close() }()

			cred := testUUID1
			if tc.proto == wire.ProtoTrojan || tc.proto == wire.ProtoShadowsocks {
				cred = testPass1
			}
			client := startXrayClient(t, tc.proto, port, cred, tc.flow, tc.ssMethod, tc.transport, tc.secType, "example.com", pubKey, shortIDBytes)
			defer func() { _ = client.Close() }()

			verifyTCPRoundTrip(t, client, echoAddr, tc.tcpSize)
			assertUserTraffic(t, stack.stats, uid, tc.name, uint64(tc.tcpSize), uint64(tc.tcpSize))

			if tc.testUDP {
				verifyUDPRoundTripTwoTargets(t, client, udp1, udp2)
				assertUserTraffic(t, stack.stats, uid, tc.name, 20, 20)
			}
		})
	}
}

func TestUDPDisabledRejectsUDP(t *testing.T) {
	certPEM, keyPEM, _ := generateSelfSignedCert(t, "example.com")
	udpTarget := startUDPEcho(t, "NO:")
	tlsSec := wire.SecuritySettings{Type: "tls", CertPEM: certPEM, KeyPEM: keyPEM}

	for _, tc := range []struct {
		name     string
		proto    string
		settings any
		cred     string
	}{
		{
			name:     "vless-udp-disabled",
			proto:    wire.ProtoVLESS,
			settings: wire.VLESSSettings{Decryption: "none", UDP: false, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec},
			cred:     testUUID1,
		},
		{
			name:     "trojan-udp-disabled",
			proto:    wire.ProtoTrojan,
			settings: wire.TrojanSettings{UDP: false, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec},
			cred:     testPass1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stack := newTestStack()
			port := freeTCPPort(t)
			inb, err := core.NewInbound(core.InboundConfig{
				Tag:      tc.name,
				Protocol: tc.proto,
				Listen:   "127.0.0.1",
				Port:     port,
				Settings: mustJSON(t, tc.settings),
				Users:    []core.User{{ID: 88, UUID: testUUID1, Password: testPass1}},
			}, stack.env)
			if err != nil {
				t.Fatalf("NewInbound: %v", err)
			}
			if err := inb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer func() { _ = inb.Close() }()

			client := startXrayClient(t, tc.proto, port, tc.cred, "", "", wire.TransportSettings{Type: "tcp"}, "tls", "example.com", nil, nil)
			defer func() { _ = client.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			pc, err := xraycore.DialUDP(ctx, client)
			if err != nil {
				return // rejected on dial
			}
			defer pc.Close()
			_, _ = pc.WriteTo([]byte("blocked-udp"), udpTarget)
			done := make(chan struct{})
			var gotReply bool
			go func() {
				defer close(done)
				buf := make([]byte, 256)
				n, _, rerr := pc.ReadFrom(buf)
				if rerr == nil && n > 0 {
					gotReply = true
				}
			}()
			select {
			case <-done:
				if gotReply {
					t.Fatalf("expected UDP to be rejected when UDP=false, but got reply")
				}
			case <-time.After(700 * time.Millisecond):
				_ = pc.Close()
				<-done
			}
		})
	}
}

func TestUpdateUsersTrackerKillAndGoroutineCleanup(t *testing.T) {
	certPEM, keyPEM, decoyCert := generateSelfSignedCert(t, "example.com")
	decoyAddr := startTLSDecoy(t, decoyCert)
	privB64, pubKey := generateRealityKeypair(t)
	shortIDHex := "11223344"
	shortIDBytes, _ := hex.DecodeString(shortIDHex)
	echoAddr := startTCPEcho(t)

	tlsSec := wire.SecuritySettings{Type: "tls", CertPEM: certPEM, KeyPEM: keyPEM}
	realitySec := wire.SecuritySettings{
		Type: "reality",
		Reality: &wire.RealitySettings{
			Dest:        decoyAddr,
			ServerNames: []string{"example.com"},
			PrivateKey:  privB64,
			ShortIDs:    []string{shortIDHex},
		},
	}

	for _, proto := range []string{wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess, wire.ProtoShadowsocks} {
		t.Run(proto, func(t *testing.T) {
			runtime.GC()
			time.Sleep(50 * time.Millisecond)
			baseGoroutines := runtime.NumGoroutine()

			stack := newTestStack()
			port := freeTCPPort(t)
			tag := "hot-" + proto

			var settings any
			secType := "none"
			flow := ""
			ssMethod := ""
			switch proto {
			case wire.ProtoVLESS:
				if !raceEnabled {
					flow = "xtls-rprx-vision"
				}
				secType = "reality"
				settings = wire.VLESSSettings{Flow: flow, Decryption: "none", UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: realitySec}
			case wire.ProtoTrojan:
				secType = "tls"
				settings = wire.TrojanSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: tlsSec}
			case wire.ProtoVMess:
				settings = wire.VMessSettings{UDP: true, Transport: wire.TransportSettings{Type: "tcp"}, Security: wire.SecuritySettings{Type: "none"}}
			case wire.ProtoShadowsocks:
				ssMethod = "aes-256-gcm"
				settings = wire.ShadowsocksSettings{Method: ssMethod, UDP: true}
			}

			inb, err := core.NewInbound(core.InboundConfig{
				Tag:      tag,
				Protocol: proto,
				Listen:   "127.0.0.1",
				Port:     port,
				Settings: mustJSON(t, settings),
				Users: []core.User{
					{ID: 101, UUID: testUUID1, Password: testPass1},
					{ID: 102, UUID: testUUID2, Password: testPass2},
				},
			}, stack.env)
			if err != nil {
				t.Fatalf("NewInbound: %v", err)
			}
			if err := inb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}

			cred1, cred2 := testUUID1, testUUID2
			if proto == wire.ProtoTrojan || proto == wire.ProtoShadowsocks {
				cred1, cred2 = testPass1, testPass2
			}
			client1 := startXrayClient(t, proto, port, cred1, flow, ssMethod, wire.TransportSettings{Type: "tcp"}, secType, "example.com", pubKey, shortIDBytes)
			client2 := startXrayClient(t, proto, port, cred2, flow, ssMethod, wire.TransportSettings{Type: "tcp"}, secType, "example.com", pubKey, shortIDBytes)

			dest := xraynet.TCPDestination(xraynet.IPAddress(echoAddr.IP), xraynet.Port(echoAddr.Port))
			conn1, err := xraycore.Dial(context.Background(), client1, dest)
			if err != nil {
				t.Fatalf("dial user 101: %v", err)
			}
			if _, err := conn1.Write([]byte("ping")); err != nil {
				t.Fatalf("write ping: %v", err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(conn1, buf); err != nil {
				t.Fatalf("read pong: %v", err)
			}
			if got := len(stack.tracker.List(101)); got != 1 {
				t.Fatalf("expected 1 tracked conn for user 101, got %d", got)
			}

			if err := inb.UpdateUsers([]core.User{{ID: 102, UUID: testUUID2, Password: testPass2}}); err != nil {
				t.Fatalf("UpdateUsers: %v", err)
			}

			ctxFail, cancelFail := context.WithTimeout(context.Background(), 2*time.Second)
			badConn, dialErr := xraycore.Dial(ctxFail, client1, dest)
			if dialErr == nil {
				_, _ = badConn.Write([]byte("should-fail"))
				one := make([]byte, 1)
				_, readErr := badConn.Read(one)
				_ = badConn.Close()
				if readErr == nil {
					cancelFail()
					t.Fatalf("removed user 101 unexpectedly succeeded on new connection")
				}
			}
			cancelFail()

			conn2, err := xraycore.Dial(context.Background(), client2, dest)
			if err != nil {
				t.Fatalf("dial user 102 after UpdateUsers: %v", err)
			}
			if _, err := conn2.Write([]byte("ok")); err != nil {
				t.Fatalf("write user 102: %v", err)
			}
			okBuf := make([]byte, 2)
			if _, err := io.ReadFull(conn2, okBuf); err != nil {
				t.Fatalf("read user 102: %v", err)
			}
			_ = conn2.Close()

			var readDone sync.WaitGroup
			readDone.Add(1)
			readErrCh := make(chan error, 1)
			go func() {
				defer readDone.Done()
				tmp := make([]byte, 16)
				_, rerr := conn1.Read(tmp)
				readErrCh <- rerr
			}()

			if killed := stack.tracker.KillUser(101); killed != 1 {
				t.Fatalf("tracker.KillUser(101) = %d, want 1", killed)
			}
			select {
			case rerr := <-readErrCh:
				if rerr == nil {
					t.Fatalf("expected read error on killed client conn")
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("client conn did not unblock after tracker.KillUser")
			}
			_ = conn1.Close()
			readDone.Wait()

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) && stack.tracker.Count() > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			if c := stack.tracker.Count(); c != 0 {
				t.Fatalf("tracker.Count() = %d after kill, want 0", c)
			}

			_ = client1.Close()
			_ = client2.Close()
			if err := inb.Close(); err != nil {
				t.Fatalf("inb.Close: %v", err)
			}

			settleDeadline := time.Now().Add(3 * time.Second)
			var finalG int
			for {
				runtime.GC()
				finalG = runtime.NumGoroutine()
				if finalG <= baseGoroutines+4 || time.Now().After(settleDeadline) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("[%s] goroutines: baseline=%d final=%d", proto, baseGoroutines, finalG)
			if finalG > baseGoroutines+4 {
				t.Fatalf("goroutine leak: baseline=%d final=%d", baseGoroutines, finalG)
			}
		})
	}
}
