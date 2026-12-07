package xray_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"

	"zproxy/internal/core"
	_ "zproxy/internal/core/xray"
	"zproxy/internal/wire"
)

func genTestVLESSEnc(t *testing.T) (decryption, protoClientEnc string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	return "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(priv.Bytes()), pubB64
}

func startXHTTPClient(t *testing.T, port int, uuid, encryption, mode, path, secType, serverName string, pubKey, shortID, certPin []byte) *xraycore.Instance {
	t.Helper()
	sc := &internet.StreamConfig{
		ProtocolName: "splithttp",
		TransportSettings: []*internet.TransportConfig{{
			ProtocolName: "splithttp",
			Settings: serial.ToTypedMessage(&splithttp.Config{
				Host: serverName,
				Path: path,
				Mode: mode,
			}),
		}},
	}
	switch secType {
	case "tls":
		tc := &xraytls.Config{ServerName: serverName}
		if len(certPin) > 0 {
			tc.PinnedPeerCertSha256 = [][]byte{certPin}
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
	if encryption == "" {
		encryption = "none"
	}
	ep := &protocol.ServerEndpoint{
		Address: xraynet.NewIPOrDomain(xraynet.ParseAddress("127.0.0.1")),
		Port:    uint32(port),
		User: &protocol.User{
			Account: serial.ToTypedMessage(&vless.Account{
				Id:         uuid,
				Encryption: encryption,
			}),
		},
	}
	return startClientInstance(t, &xraycore.OutboundHandlerConfig{
		Tag:            "proxy",
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: sc}),
		ProxySettings:  serial.ToTypedMessage(&vlessoutbound.Config{Vnext: ep}),
	})
}

func TestXrayXHTTPModesAndVLESSEncryption(t *testing.T) {
	certPEM, keyPEM, decoyCert := generateSelfSignedCert(t, "example.com")
	certPinSum := sha256.Sum256(decoyCert.Certificate[0])
	certPin := certPinSum[:]
	decoyAddr := startTLSDecoy(t, decoyCert)
	privB64, pubKey := generateRealityKeypair(t)
	shortIDHex := "01020304"
	shortIDBytes, _ := hex.DecodeString(shortIDHex)
	echoAddr := startTCPEcho(t)
	decStr, encStr := genTestVLESSEnc(t)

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

	// 1. XHTTP 4 modes × security (none/tls/reality) + extra passthrough
	xhttpCases := []struct {
		name  string
		mode  string
		sec   wire.SecuritySettings
		extra json.RawMessage
	}{
		{"xhttp-auto-none", "auto", noneSec, json.RawMessage(`{"xPaddingBytes":"100-1000"}`)},
		{"xhttp-packet-up-tls", "packet-up", tlsSec, nil},
		{"xhttp-stream-up-reality", "stream-up", realitySec, nil},
		{"xhttp-stream-one-tls", "stream-one", tlsSec, nil},
	}
	for i, tc := range xhttpCases {
		t.Run(tc.name, func(t *testing.T) {
			if raceEnabled {
				t.Skip("upstream xray-core splithttp client WaitReadCloser (client.go:179,189) triggers data race under -race")
			}
			stack := newTestStack()
			port := freeTCPPort(t)
			uid := int64(500 + i)
			host := "example.com"
			if tc.sec.Type == "none" {
				host = ""
			}
			inb, err := core.NewInbound(core.InboundConfig{
				Tag:      tc.name,
				Protocol: wire.ProtoVLESS,
				Listen:   "127.0.0.1",
				Port:     port,
				Settings: mustJSON(t, wire.VLESSSettings{
					Decryption: "none",
					UDP:        true,
					Transport:  wire.TransportSettings{Type: "xhttp", Path: "/xh", Host: host, Mode: tc.mode, Extra: tc.extra},
					Security:   tc.sec,
				}),
				Users: []core.User{{ID: uid, UUID: testUUID1}},
			}, stack.env)
			if err != nil {
				t.Fatalf("NewInbound: %v", err)
			}
			if err := inb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer func() { _ = inb.Close() }()

			client := startXHTTPClient(t, port, testUUID1, "none", tc.mode, "/xh", tc.sec.Type, host, pubKey, shortIDBytes, certPin)
			defer func() { _ = client.Close() }()

			verifyTCPRoundTrip(t, client, echoAddr, 64*1024)
			assertUserTraffic(t, stack.stats, uid, tc.name, 64*1024, 64*1024)
		})
	}

	// 2. VLESS Encryption over TCP and XHTTP
	t.Run("vless-enc-tcp", func(t *testing.T) {
		stack := newTestStack()
		port := freeTCPPort(t)
		const uid int64 = 601
		inb, err := core.NewInbound(core.InboundConfig{
			Tag:      "enc-tcp",
			Protocol: wire.ProtoVLESS,
			Listen:   "127.0.0.1",
			Port:     port,
			Settings: mustJSON(t, wire.VLESSSettings{
				Decryption: decStr,
				UDP:        true,
				Transport:  wire.TransportSettings{Type: "tcp"},
				Security:   noneSec,
			}),
			Users: []core.User{{ID: uid, UUID: testUUID1}},
		}, stack.env)
		if err != nil {
			t.Fatalf("NewInbound: %v", err)
		}
		if err := inb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = inb.Close() }()

		ep := &protocol.ServerEndpoint{
			Address: xraynet.NewIPOrDomain(xraynet.ParseAddress("127.0.0.1")),
			Port:    uint32(port),
			User: &protocol.User{
				Account: serial.ToTypedMessage(&vless.Account{Id: testUUID1, Encryption: encStr}),
			},
		}
		client := startClientInstance(t, &xraycore.OutboundHandlerConfig{
			Tag:            "proxy",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{ProtocolName: "tcp"}}),
			ProxySettings:  serial.ToTypedMessage(&vlessoutbound.Config{Vnext: ep}),
		})
		defer func() { _ = client.Close() }()

		verifyTCPRoundTrip(t, client, echoAddr, 64*1024)
		assertUserTraffic(t, stack.stats, uid, "enc-tcp", 64*1024, 64*1024)
	})

	t.Run("vless-enc-xhttp", func(t *testing.T) {
		if raceEnabled {
			t.Skip("upstream xray-core splithttp client WaitReadCloser (client.go:179,189) triggers data race under -race")
		}
		stack := newTestStack()
		port := freeTCPPort(t)
		const uid int64 = 602
		inb, err := core.NewInbound(core.InboundConfig{
			Tag:      "enc-xhttp",
			Protocol: wire.ProtoVLESS,
			Listen:   "127.0.0.1",
			Port:     port,
			Settings: mustJSON(t, wire.VLESSSettings{
				Decryption: decStr,
				UDP:        true,
				Transport:  wire.TransportSettings{Type: "xhttp", Path: "/enc", Mode: "stream-one"},
				Security:   noneSec,
			}),
			Users: []core.User{{ID: uid, UUID: testUUID1}},
		}, stack.env)
		if err != nil {
			t.Fatalf("NewInbound: %v", err)
		}
		if err := inb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = inb.Close() }()

		client := startXHTTPClient(t, port, testUUID1, encStr, "stream-one", "/enc", "none", "", nil, nil, nil)
		defer func() { _ = client.Close() }()

		verifyTCPRoundTrip(t, client, echoAddr, 64*1024)
		assertUserTraffic(t, stack.stats, uid, "enc-xhttp", 64*1024, 64*1024)
	})

	t.Run("vless-fallback-non-loopback-rejected", func(t *testing.T) {
		stack := newTestStack()
		port := freeTCPPort(t)
		inb, err := core.NewInbound(core.InboundConfig{
			Tag:      "bad-fb",
			Protocol: wire.ProtoVLESS,
			Listen:   "127.0.0.1",
			Port:     port,
			Settings: mustJSON(t, wire.VLESSSettings{
				Decryption: "none",
				UDP:        true,
				Transport:  wire.TransportSettings{Type: "tcp"},
				Security:   tlsSec,
				Fallbacks:  []wire.FallbackRule{{ALPN: "h2", Dest: "10.0.0.5:18321"}},
			}),
			Users: []core.User{{ID: 610, UUID: testUUID1}},
		}, stack.env)
		if err == nil {
			err = inb.Start(context.Background())
			if err == nil {
				_ = inb.Close()
			}
		}
		if err == nil {
			t.Fatal("expected non-loopback fallback dest to be rejected by agent")
		}
	})

	t.Run("vless-fallback-xhttp-split-no-double-count", func(t *testing.T) {
		if raceEnabled {
			t.Skip("upstream xray-core splithttp client WaitReadCloser (client.go:179,189) triggers data race under -race")
		}
		stack := newTestStack()
		xhttpPort := freeTCPPort(t)
		tlsPort := freeTCPPort(t)
		const uid int64 = 611

		xhttpInb, err := core.NewInbound(core.InboundConfig{
			Tag:      "xhttp-up",
			Protocol: wire.ProtoVLESS,
			Listen:   "127.0.0.1",
			Port:     xhttpPort,
			Settings: mustJSON(t, wire.VLESSSettings{
				Decryption: "none",
				UDP:        true,
				Transport: wire.TransportSettings{
					Type:  "xhttp",
					Path:  "/split",
					Mode:  "packet-up",
					Extra: json.RawMessage(`{"acceptProxyProtocol":true}`),
				},
				Security: noneSec,
			}),
			Users: []core.User{{ID: uid, UUID: testUUID1}},
		}, stack.env)
		if err != nil {
			t.Fatalf("NewInbound xhttp: %v", err)
		}
		if err := xhttpInb.Start(context.Background()); err != nil {
			t.Fatalf("Start xhttp: %v", err)
		}
		defer func() { _ = xhttpInb.Close() }()

		tlsSecH2 := tlsSec
		tlsSecH2.ALPN = []string{"h2", "http/1.1"}
		tlsInb, err := core.NewInbound(core.InboundConfig{
			Tag:      "tls-dl",
			Protocol: wire.ProtoVLESS,
			Listen:   "127.0.0.1",
			Port:     tlsPort,
			Settings: mustJSON(t, wire.VLESSSettings{
				Decryption: "none",
				UDP:        true,
				Transport:  wire.TransportSettings{Type: "tcp"},
				Security:   tlsSecH2,
				Fallbacks: []wire.FallbackRule{{
					ALPN: "h2",
					Path: "",
					Dest: fmt.Sprintf("127.0.0.1:%d", xhttpPort),
					Xver: 2,
				}},
			}),
			Users: []core.User{{ID: uid, UUID: testUUID1}},
		}, stack.env)
		if err != nil {
			t.Fatalf("NewInbound tls-dl: %v", err)
		}
		if err := tlsInb.Start(context.Background()); err != nil {
			t.Fatalf("Start tls-dl: %v", err)
		}
		defer func() { _ = tlsInb.Close() }()

		// XHTTP client: uplink -> xhttpPort (plain), downloadSettings -> tlsPort (TLS+h2 fallback -> xhttpPort).
		dlTLS := &xraytls.Config{
			ServerName:           "xhttp.test.local",
			NextProtocol:         []string{"h2"},
			PinnedPeerCertSha256: [][]byte{certPin},
		}
		dlStream := &internet.StreamConfig{
			Address:      xraynet.NewIPOrDomain(xraynet.ParseAddress("127.0.0.1")),
			Port:         uint32(tlsPort),
			ProtocolName: "splithttp",
			TransportSettings: []*internet.TransportConfig{{
				ProtocolName: "splithttp",
				Settings: serial.ToTypedMessage(&splithttp.Config{
					Host: "xhttp.test.local",
					Path: "/split",
					Mode: "packet-up",
				}),
			}},
			SecurityType:     serial.GetMessageType(dlTLS),
			SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(dlTLS)},
		}
		upStream := &internet.StreamConfig{
			ProtocolName: "splithttp",
			TransportSettings: []*internet.TransportConfig{{
				ProtocolName: "splithttp",
				Settings: serial.ToTypedMessage(&splithttp.Config{
					Path:             "/split",
					Mode:             "packet-up",
					DownloadSettings: dlStream,
				}),
			}},
		}
		ep := &protocol.ServerEndpoint{
			Address: xraynet.NewIPOrDomain(xraynet.ParseAddress("127.0.0.1")),
			Port:    uint32(xhttpPort),
			User: &protocol.User{
				Account: serial.ToTypedMessage(&vless.Account{
					Id:         testUUID1,
					Encryption: "none",
				}),
			},
		}
		client := startClientInstance(t, &xraycore.OutboundHandlerConfig{
			Tag:            "proxy",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: upStream}),
			ProxySettings:  serial.ToTypedMessage(&vlessoutbound.Config{Vnext: ep}),
		})
		defer func() { _ = client.Close() }()

		verifyTCPRoundTrip(t, client, echoAddr, 64*1024)

		// Traffic must be accounted on xhttp-up, and NOT double-counted on tls-dl!
		var upX, downX, upDL, downDL uint64
		for _, it := range stack.stats.Snapshot() {
			switch it.InboundTag {
			case "xhttp-up":
				if it.UserID == uid {
					upX += it.Up
					downX += it.Down
				}
			case "tls-dl":
				upDL += it.Up
				downDL += it.Down
			}
		}
		if upX < 64*1024 || downX < 64*1024 {
			assertUserTraffic(t, stack.stats, uid, "xhttp-up", 64*1024-upX, 64*1024-downX)
		}
		if upDL > 0 || downDL > 0 {
			t.Fatalf("expected 0 traffic on fallback inbound tls-dl, got up=%d down=%d", upDL, downDL)
		}
	})
}
