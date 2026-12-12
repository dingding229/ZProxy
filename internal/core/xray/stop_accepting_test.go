package xray_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// TestXrayStopAcceptingDoesNotKillInFlightHandshake 验证：
// 平滑升级期间调用 StopAccepting() 只应关闭监听 socket，不得关闭 Dispatcher；
// 在 StopAccepting() 之前已被 TCP Accept 但尚未完成 VLESS 握手/尚未进入 DispatchLink 的连接，
// 在 StopAccepting() 之后仍应正常完成转发而不被误杀（EOF / RST）。
func TestXrayStopAcceptingDoesNotKillInFlightHandshake(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.ReadAll(conn)
				_, _ = conn.Write([]byte("OK"))
			}(c)
		}
	}()
	backendAddr := backendLn.Addr().(*net.TCPAddr)

	portLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port: %v", err)
	}
	vlessPort := portLn.Addr().(*net.TCPAddr).Port
	_ = portLn.Close()

	rtr := router.New(direct.New(direct.Config{}), tracker.New(), stats.New(), discardLogger())
	settings, _ := json.Marshal(wire.VLESSSettings{
		Transport: wire.TransportSettings{Type: "tcp"},
		Security:  wire.SecuritySettings{Type: "none"},
	})
	inb, err := core.NewInbound(core.InboundConfig{
		Tag:      "vless-stop-accept",
		Protocol: wire.ProtoVLESS,
		Listen:   "127.0.0.1",
		Port:     vlessPort,
		Settings: settings,
		Users:    []core.User{{ID: 1, Name: "u1", UUID: testUUID1}},
	}, core.Env{
		Handler: rtr,
		Logger:  discardLogger(),
	})
	if err != nil {
		t.Fatalf("new inbound: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatalf("start inbound: %v", err)
	}
	defer inb.Close()

	// 1. 建立 TCP 连接，让 Xray TCP Hub Accept，但暂不发送 VLESS 头（模拟高负载下握手尚未进入 DispatchLink）
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(vlessPort)), 5*time.Second)
	if err != nil {
		t.Fatalf("dial vless: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// 等待服务端 Accept 完成
	time.Sleep(50 * time.Millisecond)

	// 2. 触发平滑升级 StopAccepting()
	stopper, ok := inb.(fdpass.AcceptStopper)
	if !ok {
		t.Fatalf("xray inbound does not implement fdpass.AcceptStopper")
	}
	if err := stopper.StopAccepting(); err != nil {
		t.Fatalf("StopAccepting: %v", err)
	}

	// 3. 在 StopAccepting() 之后发送 VLESS 头与请求体，必须正常完成而非被 dispatcher closed 误杀
	uuidBytes, err := hex.DecodeString(strings.ReplaceAll(testUUID1, "-", ""))
	if err != nil {
		t.Fatalf("decode uuid: %v", err)
	}
	var hdr bytes.Buffer
	hdr.WriteByte(0x00)
	hdr.Write(uuidBytes)
	hdr.WriteByte(0x00) // addons len
	hdr.WriteByte(0x01) // TCP
	_ = binary.Write(&hdr, binary.BigEndian, uint16(backendAddr.Port))
	hdr.WriteByte(0x01) // IPv4
	hdr.Write(backendAddr.IP.To4())
	hdr.WriteString("PING")
	if _, err := conn.Write(hdr.Bytes()); err != nil {
		t.Fatalf("write vless req: %v", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}

	var vh [2]byte
	if _, err := io.ReadFull(conn, vh[:]); err != nil {
		t.Fatalf("read vless response header after StopAccepting failed: %v", err)
	}
	if vh[1] > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(vh[1])); err != nil {
			t.Fatalf("read vless addons: %v", err)
		}
	}
	body, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read vless body: %v", err)
	}
	if string(body) != "OK" {
		t.Fatalf("got body %q, want %q", string(body), "OK")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
