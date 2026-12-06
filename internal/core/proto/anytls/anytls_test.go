package anytls_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/proto/anytls"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func genTestCert(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "anytls.test"},
		DNSNames:     []string{"anytls.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func dialAnyTLS(t *testing.T, addr, password string, padLen uint16) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	h := sha256.Sum256([]byte(password))
	hdr := make([]byte, 34+int(padLen))
	copy(hdr[:32], h[:])
	binary.BigEndian.PutUint16(hdr[32:34], padLen)
	if _, err := conn.Write(hdr); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	return conn
}

func encodeSocksAddrIPv4(ip [4]byte, port uint16) []byte {
	b := make([]byte, 7)
	b[0] = 0x01
	copy(b[1:5], ip[:])
	binary.BigEndian.PutUint16(b[5:7], port)
	return b
}

func encodeSocksAddrDomain(host string, port uint16) []byte {
	b := make([]byte, 0, 4+len(host))
	b = append(b, 0x03, byte(len(host)))
	b = append(b, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	b = append(b, p[:]...)
	return b
}

func TestAnyTLSFullFlowAndConcurrentStreams(t *testing.T) {
	// 启动本地 TCP echo 与 UDP echo 目标
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo listen: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	udpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	defer udpLn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpLn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpLn.WriteTo(buf[:n], addr)
		}
	}()
	udpPort := uint16(udpLn.LocalAddr().(*net.UDPAddr).Port)

	st := stats.New()
	tr := tracker.New()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	certPEM, keyPEM := genTestCert(t)
	customScheme := []string{"stop=4", "0=16-16", "1=100-200", "2=200-300,c,300-400"}
	settingsJSON, _ := json.Marshal(wire.AnyTLSSettings{
		CertPEM:       certPEM,
		KeyPEM:        keyPEM,
		PaddingScheme: customScheme,
	})

	inbIface, err := anytls.New(core.InboundConfig{
		Tag:      "anytls-test",
		Protocol: wire.ProtoAnyTLS,
		Listen:   "127.0.0.1",
		Port:     1, // 下面替换为动态端口
		Settings: settingsJSON,
		Users: []core.User{
			{ID: 1, Name: "alice", Password: "pass-alice"},
			{ID: 2, Name: "bob", Password: "pass-bob"},
		},
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new inbound: %v", err)
	}
	// 用随机空闲端口重新创建，避免端口冲突
	tmpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()
	_ = inbIface

	inbIface, err = anytls.New(core.InboundConfig{
		Tag:      "anytls-test",
		Protocol: wire.ProtoAnyTLS,
		Listen:   "127.0.0.1",
		Port:     freePort,
		Settings: settingsJSON,
		Users: []core.User{
			{ID: 1, Name: "alice", Password: "pass-alice"},
			{ID: 2, Name: "bob", Password: "pass-bob"},
		},
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new inbound on free port: %v", err)
	}
	inb := inbIface.(*anytls.Inbound)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatalf("start inbound: %v", err)
	}
	defer inb.Close()
	addr := inb.Addr().String()

	// 1. 验证 cmdSettings 下发 cmdUpdatePaddingScheme + cmdServerSettings + 心跳 + cmdWaste + 并发多流 TCP
	connA := dialAnyTLS(t, addr, "pass-alice", 16)
	defer connA.Close()

	if err := anytls.WriteFrame(connA, anytls.Frame{
		Command: anytls.CmdSettings,
		Data:    []byte("v=2\nclient=test/1.0\npadding-md5=00000000000000000000000000000000"),
	}); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	f1, err := anytls.ReadFrame(connA)
	if err != nil || f1.Command != anytls.CmdUpdatePaddingScheme || !strings.Contains(string(f1.Data), "stop=4") {
		t.Fatalf("expected CmdUpdatePaddingScheme, got %+v err=%v", f1, err)
	}
	f2, err := anytls.ReadFrame(connA)
	if err != nil || f2.Command != anytls.CmdServerSettings || string(f2.Data) != "v=2" {
		t.Fatalf("expected CmdServerSettings v=2, got %+v err=%v", f2, err)
	}

	// 发送 CmdWaste（应静默丢弃）和 CmdHeartRequest（应回复 CmdHeartResponse）
	_ = anytls.WriteFrame(connA, anytls.Frame{Command: anytls.CmdWaste, Data: make([]byte, 64)})
	_ = anytls.WriteFrame(connA, anytls.Frame{Command: anytls.CmdHeartRequest, StreamID: 99})
	f3, err := anytls.ReadFrame(connA)
	if err != nil || f3.Command != anytls.CmdHeartResponse || f3.StreamID != 99 {
		t.Fatalf("expected CmdHeartResponse sid=99, got %+v err=%v", f3, err)
	}

	// 在同一个 Session 上并发开启 3 条 TCP 流
	var writeMu sync.Mutex
	send := func(f anytls.Frame) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if err := anytls.WriteFrame(connA, f); err != nil {
			t.Errorf("write frame: %v", err)
		}
	}
	payloads := map[uint32]string{
		1: "hello-stream-1-payload",
		2: "hello-stream-2-payload-longer",
		3: "hello-stream-3-payload",
	}
	for sid, msg := range payloads {
		send(anytls.Frame{Command: anytls.CmdSYN, StreamID: sid})
		first := append(encodeSocksAddrIPv4([4]byte{127, 0, 0, 1}, tcpPort), []byte(msg)...)
		send(anytls.Frame{Command: anytls.CmdPSH, StreamID: sid, Data: first})
	}

	gotSynAck := make(map[uint32]bool)
	gotData := make(map[uint32]*bytes.Buffer)
	for len(gotSynAck) < 3 || len(gotData[1].Bytes()) < len(payloads[1]) || len(gotData[2].Bytes()) < len(payloads[2]) || len(gotData[3].Bytes()) < len(payloads[3]) {
		_ = connA.SetReadDeadline(time.Now().Add(5 * time.Second))
		fr, err := anytls.ReadFrame(connA)
		if err != nil {
			t.Fatalf("read frame during multi-stream: %v", err)
		}
		switch fr.Command {
		case anytls.CmdSYNACK:
			if len(fr.Data) != 0 {
				t.Fatalf("unexpected synack error: %s", string(fr.Data))
			}
			gotSynAck[fr.StreamID] = true
		case anytls.CmdPSH:
			if gotData[fr.StreamID] == nil {
				gotData[fr.StreamID] = &bytes.Buffer{}
			}
			gotData[fr.StreamID].Write(fr.Data)
		}
		if gotData[1] == nil {
			gotData[1] = &bytes.Buffer{}
		}
		if gotData[2] == nil {
			gotData[2] = &bytes.Buffer{}
		}
		if gotData[3] == nil {
			gotData[3] = &bytes.Buffer{}
		}
	}
	for sid, want := range payloads {
		if gotData[sid].String() != want {
			t.Fatalf("stream %d echo mismatch: got %q want %q", sid, gotData[sid].String(), want)
		}
		send(anytls.Frame{Command: anytls.CmdFIN, StreamID: sid})
	}

	// 2. 验证 UoT v2 UDP 往返（connect 模式 + non-connect 模式）
	// 2a. isConnect = 1
	send(anytls.Frame{Command: anytls.CmdSYN, StreamID: 10})
	uotConnInit := encodeSocksAddrDomain(anytls.UoTV2MagicAddress, 0)
	uotConnInit = append(uotConnInit, 1, 0x01, 127, 0, 0, 1, byte(udpPort>>8), byte(udpPort))
	udpMsg1 := []byte("uot-connect-ping")
	uotConnInit = append(uotConnInit, byte(len(udpMsg1)>>8), byte(len(udpMsg1)))
	uotConnInit = append(uotConnInit, udpMsg1...)
	send(anytls.Frame{Command: anytls.CmdPSH, StreamID: 10, Data: uotConnInit})

	var uotResp1 bytes.Buffer
	for uotResp1.Len() < 2+len(udpMsg1) {
		_ = connA.SetReadDeadline(time.Now().Add(5 * time.Second))
		fr, err := anytls.ReadFrame(connA)
		if err != nil {
			t.Fatalf("read uot connect resp: %v", err)
		}
		if fr.Command == anytls.CmdPSH && fr.StreamID == 10 {
			uotResp1.Write(fr.Data)
		}
	}
	if string(uotResp1.Bytes()[2:]) != string(udpMsg1) {
		t.Fatalf("uot connect mismatch: got %q", uotResp1.Bytes()[2:])
	}
	send(anytls.Frame{Command: anytls.CmdFIN, StreamID: 10})

	// 2b. isConnect = 0 (non-connect 模式)
	send(anytls.Frame{Command: anytls.CmdSYN, StreamID: 11})
	uotNonConnInit := encodeSocksAddrDomain(anytls.UoTV2MagicAddress, 0)
	uotNonConnInit = append(uotNonConnInit, 0, 0x01, 0, 0, 0, 0, 0, 0) // isConnect=0 + SocksAddr 0.0.0.0:0
	udpMsg2 := []byte("uot-nonconnect-ping")
	uotNonConnInit = append(uotNonConnInit, 0x00, 127, 0, 0, 1, byte(udpPort>>8), byte(udpPort))
	uotNonConnInit = append(uotNonConnInit, byte(len(udpMsg2)>>8), byte(len(udpMsg2)))
	uotNonConnInit = append(uotNonConnInit, udpMsg2...)
	send(anytls.Frame{Command: anytls.CmdPSH, StreamID: 11, Data: uotNonConnInit})

	var uotResp2 bytes.Buffer
	// 1B atyp + 4B ipv4 + 2B port + 2B len + payload
	wantLen2 := 1 + 4 + 2 + 2 + len(udpMsg2)
	for uotResp2.Len() < wantLen2 {
		_ = connA.SetReadDeadline(time.Now().Add(5 * time.Second))
		fr, err := anytls.ReadFrame(connA)
		if err != nil {
			t.Fatalf("read uot non-connect resp: %v", err)
		}
		if fr.Command == anytls.CmdPSH && fr.StreamID == 11 {
			uotResp2.Write(fr.Data)
		}
	}
	if uotResp2.Bytes()[0] != 0x00 || string(uotResp2.Bytes()[9:]) != string(udpMsg2) {
		t.Fatalf("uot non-connect mismatch: %x", uotResp2.Bytes())
	}
	send(anytls.Frame{Command: anytls.CmdFIN, StreamID: 11})

	// 3. 第二个用户 Bob 发起 TCP 往返，验证流量分别归属
	connB := dialAnyTLS(t, addr, "pass-bob", 8)
	defer connB.Close()
	_ = anytls.WriteFrame(connB, anytls.Frame{Command: anytls.CmdSettings, Data: []byte("v=2")})
	_, _ = anytls.ReadFrame(connB) // updatePaddingScheme
	_, _ = anytls.ReadFrame(connB) // serverSettings
	_ = anytls.WriteFrame(connB, anytls.Frame{Command: anytls.CmdSYN, StreamID: 1})
	bobMsg := "bob-secret-echo-message"
	_ = anytls.WriteFrame(connB, anytls.Frame{
		Command:  anytls.CmdPSH,
		StreamID: 1,
		Data:     append(encodeSocksAddrIPv4([4]byte{127, 0, 0, 1}, tcpPort), []byte(bobMsg)...),
	})
	var bobBuf bytes.Buffer
	for bobBuf.Len() < len(bobMsg) {
		_ = connB.SetReadDeadline(time.Now().Add(5 * time.Second))
		fr, err := anytls.ReadFrame(connB)
		if err != nil {
			t.Fatalf("read bob resp: %v", err)
		}
		if fr.Command == anytls.CmdPSH && fr.StreamID == 1 {
			bobBuf.Write(fr.Data)
		}
	}
	if bobBuf.String() != bobMsg {
		t.Fatalf("bob echo mismatch: %q", bobBuf.String())
	}
	_ = anytls.WriteFrame(connB, anytls.Frame{Command: anytls.CmdFIN, StreamID: 1})

	// 检查用户 1 和用户 2 均有正确流量计数
	time.Sleep(100 * time.Millisecond)
	snap := st.Snapshot()
	gotUser := make(map[int64]uint64)
	for _, it := range snap {
		gotUser[it.UserID] += it.Up + it.Down
	}
	if gotUser[1] == 0 || gotUser[2] == 0 {
		t.Fatalf("expected non-zero stats for both users, got %+v", gotUser)
	}

	// 4. 错误密码被拒
	badConn := dialAnyTLS(t, addr, "wrong-password", 0)
	defer badConn.Close()
	_ = anytls.WriteFrame(badConn, anytls.Frame{Command: anytls.CmdSettings, Data: []byte("v=2")})
	_ = badConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := anytls.ReadFrame(badConn); err == nil {
		t.Fatal("expected wrong password connection to fail")
	}

	// 5. UpdateUsers 移除 alice 后，alice 的新连接与旧会话上的新流都被拒
	_ = inb.UpdateUsers([]core.User{{ID: 2, Name: "bob", Password: "pass-bob"}})

	// 旧会话发 CmdSYN 应收到 CmdAlert
	send(anytls.Frame{Command: anytls.CmdSYN, StreamID: 20})
	_ = connA.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotAlert := false
	for i := 0; i < 4; i++ {
		fr, err := anytls.ReadFrame(connA)
		if err != nil {
			break
		}
		if fr.Command == anytls.CmdAlert {
			gotAlert = true
			break
		}
	}
	if !gotAlert {
		t.Fatal("expected CmdAlert when removed user opens new stream on existing session")
	}

	// 6. 未发 CmdSettings 直接发 CmdSYN 应收到 CmdAlert
	noSetConn := dialAnyTLS(t, addr, "pass-bob", 0)
	defer noSetConn.Close()
	_ = anytls.WriteFrame(noSetConn, anytls.Frame{Command: anytls.CmdSYN, StreamID: 1})
	_ = noSetConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	frAlert, err := anytls.ReadFrame(noSetConn)
	if err != nil || frAlert.Command != anytls.CmdAlert {
		t.Fatalf("expected CmdAlert for CmdSYN before CmdSettings, got %+v err=%v", frAlert, err)
	}
}

func TestValidatePaddingScheme(t *testing.T) {
	if _, md5Hex, err := anytls.ValidatePaddingScheme(nil); err != nil || len(md5Hex) != 32 {
		t.Fatalf("default scheme failed: md5=%q err=%v", md5Hex, err)
	}
	if _, _, err := anytls.ValidatePaddingScheme([]string{"stop=4", "0=10-20", "1=100-200,c,300-400"}); err != nil {
		t.Fatalf("valid custom scheme rejected: %v", err)
	}
	badCases := [][]string{
		{"0=10-20"},                 // missing stop
		{"stop=2", "0=10-20,30-40"}, // packet 0 cannot split
		{"stop=2", "0=c"},           // packet 0 cannot use c
		{"stop=2", "1=500-100"},     // hi < lo
		{"stop=2", "bad=10-20"},     // invalid key
		{"stop=2", "1=abc"},         // invalid range
	}
	for _, bc := range badCases {
		if _, _, err := anytls.ValidatePaddingScheme(bc); err == nil {
			t.Fatalf("expected invalid padding scheme %v to fail", bc)
		}
	}
}

func FuzzAnyTLSFrame(f *testing.F) {
	// 种子：合法帧、截断帧、UoT 请求、SocksAddr
	f.Add([]byte{anytls.CmdSettings, 0, 0, 0, 0, 0, 3, 'v', '=', '2'})
	f.Add([]byte{anytls.CmdPSH, 0, 0, 0, 1, 0, 7, 0x01, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{1, 0x00, 127, 0, 0, 1, 0, 53})
	f.Add([]byte{0x03, 4, 't', 'e', 's', 't', 0x01, 0xbb})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := anytls.ReadFrame(bytes.NewReader(data))
		if err == nil {
			_ = anytls.ParseSettings(fr.Data)
			var out bytes.Buffer
			_ = anytls.WriteFrame(&out, fr)
		}
		_, _ = anytls.ReadSocksAddr(bytes.NewReader(data))
		_, _ = anytls.ReadUoTV2Request(bytes.NewReader(data))
	})
}

var _ = netip.Addr{}
var _ = fmt.Sprintf
