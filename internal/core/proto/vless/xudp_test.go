package vless_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/proto/vless"
)

func TestXUDPMultiSessionAndTCPSubConnRejected(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	u1Str := "11111111-1111-4111-8111-111111111111"
	u1, _ := vless.ParseUUID(u1Str)

	inb, st, tr := newTestVLESSInbound(t, "127.0.0.1:443", "example.com", "a1b2", priv.Bytes(), []core.User{
		{ID: 42, Name: "u1", UUID: u1Str},
	})

	echo1 := startUDPEcho(t)
	echo2 := startUDPEcho(t)

	cli, srv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		inb.ServeVLESSConn(context.Background(), srv)
	}()
	defer func() { _ = cli.Close(); <-done }()
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))

	// 发送 VLESS cmd=3 (Mux/XUDP) 头
	vlessHdr := buildVLESSReq(u1, nil, vless.CmdMux, core.Destination{})
	if _, err := cli.Write(vlessHdr); err != nil {
		t.Fatalf("write vless mux hdr: %v", err)
	}

	// 1. 先发一个不支持的 TCP 子连接（session 1），应收到 StatusEnd+OptError 且不断开主连接
	fTCP, err := vless.EncodeXUDPFrame(vless.XUDPFrame{
		SessionID: 1,
		Status:    vless.XUDPStatusNew,
		Network:   vless.XUDPNetworkTCP,
		HasDest:   true,
		Dest:      core.Destination{Addr: echo1.Addr(), Port: echo1.Port()},
	})
	if err != nil {
		t.Fatalf("encode tcp sub frame: %v", err)
	}
	if _, err := cli.Write(fTCP); err != nil {
		t.Fatalf("write tcp sub frame: %v", err)
	}

	// 读取 VLESS 响应头（2 字节）+ session 1 的 StatusEnd
	var respHdr [2]byte
	if _, err := io.ReadFull(cli, respHdr[:]); err != nil || respHdr != [2]byte{0, 0} {
		t.Fatalf("read vless resp hdr: %v err=%v", respHdr, err)
	}
	endFrame, err := vless.ParseXUDPFrame(cli)
	if err != nil || endFrame.SessionID != 1 || endFrame.Status != vless.XUDPStatusEnd || endFrame.Option&vless.XUDPOptError == 0 {
		t.Fatalf("expected StatusEnd+OptError for TCP sub-session, got %+v err=%v", endFrame, err)
	}

	// 2. 并发建立两个 UDP 子会话（session 10 -> echo1, session 20 -> echo2）
	f10, _ := vless.EncodeXUDPFrame(vless.XUDPFrame{
		SessionID: 10,
		Status:    vless.XUDPStatusNew,
		Option:    vless.XUDPOptData,
		Network:   vless.XUDPNetworkUDP,
		HasDest:   true,
		Dest:      core.Destination{Addr: echo1.Addr(), Port: echo1.Port()},
		HasGlobal: true,
		GlobalID:  [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		Payload:   []byte("xudp-sess-10"),
	})
	f20, _ := vless.EncodeXUDPFrame(vless.XUDPFrame{
		SessionID: 20,
		Status:    vless.XUDPStatusNew,
		Option:    vless.XUDPOptData,
		Network:   vless.XUDPNetworkUDP,
		HasDest:   true,
		Dest:      core.Destination{Addr: echo2.Addr(), Port: echo2.Port()},
		Payload:   []byte("xudp-sess-20-longer"),
	})
	if _, err := cli.Write(append(f10, f20...)); err != nil {
		t.Fatalf("write udp sessions: %v", err)
	}

	got := make(map[uint16]string)
	for len(got) < 2 {
		rf, err := vless.ParseXUDPFrame(cli)
		if err != nil {
			t.Fatalf("read xudp reply: %v", err)
		}
		if rf.Status == vless.XUDPStatusKeep && len(rf.Payload) > 0 {
			got[rf.SessionID] = string(rf.Payload)
		}
	}
	if got[10] != "xudp-sess-10" || got[20] != "xudp-sess-20-longer" {
		t.Fatalf("unexpected xudp replies: %+v", got)
	}

	// 3. 发送 StatusEnd 关闭 session 10，确认 tracker 连接数从 2 降为 1
	end10, _ := vless.EncodeXUDPFrame(vless.XUDPFrame{SessionID: 10, Status: vless.XUDPStatusEnd})
	if _, err := cli.Write(end10); err != nil {
		t.Fatalf("write end 10: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for tr.Count() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tr.Count() != 1 {
		t.Fatalf("expected 1 active tracker conn after ending session 10, got %d", tr.Count())
	}

	// 4. 关闭主连接，剩余子会话全部清理
	_ = cli.Close()
	<-done
	if tr.Count() != 0 {
		t.Fatalf("expected 0 active tracker conns after main conn closed, got %d", tr.Count())
	}

	snap := st.Snapshot()
	if len(snap) != 1 || snap[0].UserID != 42 {
		t.Fatalf("unexpected stats: %+v", snap)
	}
	wantBytes := uint64(len("xudp-sess-10") + len("xudp-sess-20-longer"))
	if snap[0].Up != wantBytes || snap[0].Down != wantBytes {
		t.Fatalf("xudp stats mismatch: got (up=%d, down=%d), want %d", snap[0].Up, snap[0].Down, wantBytes)
	}
}

func FuzzXUDPFrame(f *testing.F) {
	good1, _ := vless.EncodeXUDPFrame(vless.XUDPFrame{
		SessionID: 1,
		Status:    vless.XUDPStatusNew,
		Option:    vless.XUDPOptData,
		Network:   vless.XUDPNetworkUDP,
		HasDest:   true,
		Dest:      core.Destination{Host: "example.com", Port: 53},
		Payload:   []byte("hello"),
	})
	good2, _ := vless.EncodeXUDPFrame(vless.XUDPFrame{
		SessionID: 2,
		Status:    vless.XUDPStatusEnd,
	})
	f.Add(good1)
	f.Add(good2)
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x04, 0x00, 0x01, 0x04, 0x00})

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = vless.ParseXUDPFrame(bytes.NewReader(data))
	})
}

func TestXUDPSessionLimit(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	u1Str := "11111111-1111-4111-8111-111111111111"
	u1, _ := vless.ParseUUID(u1Str)

	inb, _, _ := newTestVLESSInbound(t, "127.0.0.1:443", "example.com", "a1b2", priv.Bytes(), []core.User{
		{ID: 42, Name: "u1", UUID: u1Str},
	})
	echo := startUDPEcho(t)

	cli, srv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		inb.ServeVLESSConn(context.Background(), srv)
	}()
	defer func() { _ = cli.Close(); <-done }()
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))

	vlessHdr := buildVLESSReq(u1, nil, vless.CmdMux, core.Destination{})
	if _, err := cli.Write(vlessHdr); err != nil {
		t.Fatalf("write vless mux hdr: %v", err)
	}

	// 开启 MaxXUDPSessionsPerConn (256) 个空载荷 UDP 子会话（不触发回包，保持活跃）
	for id := uint16(1); id <= vless.MaxXUDPSessionsPerConn; id++ {
		f, err := vless.EncodeXUDPFrame(vless.XUDPFrame{
			SessionID: id,
			Status:    vless.XUDPStatusNew,
			Network:   vless.XUDPNetworkUDP,
			HasDest:   true,
			Dest:      core.Destination{Addr: echo.Addr(), Port: echo.Port()},
		})
		if err != nil {
			t.Fatalf("encode frame %d: %v", id, err)
		}
		if _, err := cli.Write(f); err != nil {
			t.Fatalf("write frame %d: %v", id, err)
		}
	}

	// 第 257 个子会话应被拒绝并返回 StatusEnd + OptError
	overID := uint16(vless.MaxXUDPSessionsPerConn + 1)
	fOver, err := vless.EncodeXUDPFrame(vless.XUDPFrame{
		SessionID: overID,
		Status:    vless.XUDPStatusNew,
		Network:   vless.XUDPNetworkUDP,
		HasDest:   true,
		Dest:      core.Destination{Addr: echo.Addr(), Port: echo.Port()},
	})
	if err != nil {
		t.Fatalf("encode over-limit frame: %v", err)
	}
	if _, err := cli.Write(fOver); err != nil {
		t.Fatalf("write over-limit frame: %v", err)
	}

	var respHdr [2]byte
	if _, err := io.ReadFull(cli, respHdr[:]); err != nil {
		t.Fatalf("read vless resp hdr: %v", err)
	}
	fr, err := vless.ParseXUDPFrame(cli)
	if err != nil {
		t.Fatalf("parse rejection frame: %v", err)
	}
	if fr.SessionID != overID || fr.Status != vless.XUDPStatusEnd || fr.Option&vless.XUDPOptError == 0 {
		t.Fatalf("expected StatusEnd+OptError for session %d, got %+v", overID, fr)
	}
}
