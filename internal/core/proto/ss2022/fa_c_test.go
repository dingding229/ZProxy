package ss2022

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

type panicService struct {
	shadowsocks.Service
}

func (panicService) NewConnection(context.Context, net.Conn, M.Metadata) error {
	panic("injected ss2022 chacha20 panic")
}

// TestFAC01_Chacha20TCPConnPanicRecovered 验证 FA-C-01：chacha20 TCP 连接处理遇到 panic 时不会拖垮整个进程。
func TestFAC01_Chacha20TCPConnPanicRecovered(t *testing.T) {
	inb := &Inbound{
		tag:         "ss-chacha-panic",
		perUserMode: true,
		env:         core.Env{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	}
	ul := &userListener{
		inb:    inb,
		userID: 42,
		port:   12345,
		svc:    panicService{},
	}

	c1, c2 := net.Pipe()
	defer c2.Close()

	// 若未恢复 panic，本测试会直接因未捕获 panic 失败。
	ul.handleTCPConn(context.Background(), c1)

	// 确认 panic 兜底关闭了原始连接。
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := c2.Read(b[:]); err == nil {
		t.Fatalf("expected peer conn to be closed after panic recovery")
	}
}

// TestFAC02_ExportListenersFileErrorClosesExportedAndReturnsErr 验证 FA-C-02：
// ExportListeners 中任意 File() 失败时必须返回带上下文的错误，并关闭先前已导出的 FD。
func TestFAC02_ExportListenersFileErrorClosesExportedAndReturnsErr(t *testing.T) {
	t.Run("aes_mode", func(t *testing.T) {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		defer tcpLn.Close()

		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		// 主动关闭 udpConn 使 udpConn.File() 返回错误，而 tcpLn.File() 仍成功。
		_ = udpConn.Close()

		inb := &Inbound{
			tag:     "ss-aes-export",
			listen:  "127.0.0.1",
			port:    tcpLn.Addr().(*net.TCPAddr).Port,
			tcpLn:   tcpLn,
			udpConn: udpConn,
		}
		exported, err := inb.ExportListeners()
		if err == nil {
			for _, f := range exported {
				_ = f.File.Close()
			}
			t.Fatalf("expected ExportListeners to return error when udpConn.File() fails, got nil (exported=%d)", len(exported))
		}
		if len(exported) != 0 {
			for _, f := range exported {
				_ = f.File.Close()
			}
			t.Fatalf("expected nil/empty exported slice on error, got %d", len(exported))
		}
	})

	t.Run("chacha20_mode", func(t *testing.T) {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		defer tcpLn.Close()

		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		_ = udpConn.Close()

		port := tcpLn.Addr().(*net.TCPAddr).Port
		inb := &Inbound{
			tag:         "ss-chacha-export",
			listen:      "127.0.0.1",
			perUserMode: true,
			userListeners: map[int64]*userListener{
				7: {
					userID:  7,
					port:    port,
					tcpLn:   tcpLn,
					udpConn: udpConn,
				},
			},
		}
		exported, err := inb.ExportListeners()
		if err == nil {
			for _, f := range exported {
				_ = f.File.Close()
			}
			t.Fatalf("expected ExportListeners (chacha20) to return error when udpConn.File() fails, got nil (exported=%d)", len(exported))
		}
		if len(exported) != 0 {
			for _, f := range exported {
				_ = f.File.Close()
			}
			t.Fatalf("expected nil/empty exported slice on error, got %d", len(exported))
		}
	})
}

// TestFAC09_MultiServerConnConcurrentReadCloseRace 用于在 -race 下验证 FA-C-09：
// multiServerConn 正在执行 Read 时并发调用 safeServerConn.Close() 是否触发 shadowaead.Reader 数据竞态。
func TestFAC09_MultiServerConnConcurrentReadCloseRace(t *testing.T) {
	var r *shadowaead.Reader
	_, implementsCloser := any(r).(io.Closer)
	t.Logf("FA-C-09 evidence: *shadowaead.Reader implements io.Closer = %v", implementsCloser)
	rawServerKey := make([]byte, 16)
	rawUserKey := make([]byte, 16)
	_, _ = rand.Read(rawServerKey)
	_, _ = rand.Read(rawUserKey)
	serverPSK := base64.StdEncoding.EncodeToString(rawServerKey)
	userPSK := base64.StdEncoding.EncodeToString(rawUserKey)
	method := "2022-blake3-aes-128-gcm"

	clientMethod, err := shadowaead_2022.NewWithPassword(method, serverPSK+":"+userPSK, nil)
	if err != nil {
		t.Fatalf("client method: %v", err)
	}

	var wg sync.WaitGroup
	handler := &funcHandler{
		onTCP: func(ctx context.Context, meta core.Metadata, conn net.Conn) {
			defer conn.Close()
			var rwg sync.WaitGroup
			rwg.Add(1)
			go func() {
				defer rwg.Done()
				buf := make([]byte, 4096)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}()
			// 并发读期间立刻关闭，覆盖 Read 与 Close 竞争窗口
			time.Sleep(time.Millisecond)
			_ = conn.Close()
			rwg.Wait()
		},
	}

	rawSettings, _ := json.Marshal(wire.SS2022Settings{
		Method:    method,
		ServerKey: serverPSK,
	})
	inb, err := New(core.InboundConfig{
		Tag:      "ss-fac09",
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: rawSettings,
		Users:    []core.User{{ID: 1, Key: userPSK}},
	}, core.Env{
		Handler: handler,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer inb.Close()
	addr := inb.(*Inbound).Addr().String()

	const iters = 30
	for i := 0; i < iters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			defer raw.Close()
			c, derr := clientMethod.DialConn(raw, M.ParseSocksaddr("1.1.1.1:80"))
			if derr != nil {
				return
			}
			payload := make([]byte, 1024)
			for j := 0; j < 20; j++ {
				if _, err := c.Write(payload); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
}

type funcHandler struct {
	onTCP func(ctx context.Context, meta core.Metadata, conn net.Conn)
}

func (f *funcHandler) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	if f.onTCP != nil {
		f.onTCP(ctx, meta, conn)
	} else {
		_ = conn.Close()
	}
}

func (f *funcHandler) HandlePacket(_ context.Context, _ core.Metadata, pc core.PacketConn) {
	_ = pc.Close()
}
