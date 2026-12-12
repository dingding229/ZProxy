package ss2022

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

// TestM21_ShadowTLSHandleTCPCancelNoRace 验证 M21：
// SS2022 启用 ShadowTLS 时，并发取消 ctx 与 proxyproto 包装并发执行无接口变量数据竞争。
func TestM21_ShadowTLSHandleTCPCancelNoRace(t *testing.T) {
	skey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rawCfg, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: skey,
		ShadowTLS: &wire.ShadowTLSSettings{Enabled: true},
	})
	inbIface, err := New(core.InboundConfig{
		Tag:      "ss-m21",
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: rawCfg,
	}, core.Env{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	inb := inbIface.(*Inbound)

	for i := 0; i < 50; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			t.Fatal(err)
		}
		srv, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			_ = cli.Close()
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.handleTCPConn(ctx, srv)
		}()
		cancel()
		<-done
		_ = cli.Close()
	}
}

type trackingCloseWriteConn struct {
	net.Conn
	cwCalled atomic.Int32
}

func (c *trackingCloseWriteConn) CloseWrite() error {
	c.cwCalled.Add(1)
	return nil
}

// TestM24_SafeServerConnDelegatesCloseWrite 验证 M24：safeServerConn 正确透传 CloseWrite。
func TestM24_SafeServerConnDelegatesCloseWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	raw := &trackingCloseWriteConn{Conn: c1}
	sc := &safeServerConn{Conn: c1, raw: raw}
	if err := sc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite returned err: %v", err)
	}
	if raw.cwCalled.Load() != 1 {
		t.Fatalf("expected CloseWrite delegated once, got %d", raw.cwCalled.Load())
	}
	_ = time.Now()
}
