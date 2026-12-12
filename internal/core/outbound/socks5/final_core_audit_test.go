package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// TestCORE08_Socks5UDPAssociateZeroPortAndControlRead 验证：
// 1. 服务端 UDP ASSOCIATE 返回 bndPort == 0 时拒绝建连；
// 2. TCP 控制连接在未关闭前收到意外非错误字节不会误关闭 UDP 会话。
func TestCORE08_Socks5UDPAssociateZeroPortAndControlRead(t *testing.T) {
	t.Run("reject_zero_bnd_port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var buf [16]byte
			_, _ = io.ReadFull(c, buf[:3]) // VER NMETHODS METHOD
			_, _ = c.Write([]byte{0x05, 0x00})
			_, _ = io.ReadFull(c, buf[:10]) // UDP ASSOCIATE req
			// 回复 bndIP=127.0.0.1, bndPort=0
			_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		}()

		ta := ln.Addr().(*net.TCPAddr)
		ob, err := New(Config{Server: "127.0.0.1", Port: ta.Port, UDP: true})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if pc, err := ob.ListenPacket(context.Background()); err == nil {
			_ = pc.Close()
			t.Fatalf("CORE-08: expected error when bndPort==0")
		}
	})

	t.Run("ctrl_non_eof_byte_does_not_close_udp", func(t *testing.T) {
		udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		defer udpLn.Close()
		udpPort := udpLn.LocalAddr().(*net.UDPAddr).Port

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		defer ln.Close()

		releaseCtrl := make(chan struct{})
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var buf [16]byte
			_, _ = io.ReadFull(c, buf[:3])
			_, _ = c.Write([]byte{0x05, 0x00})
			_, _ = io.ReadFull(c, buf[:10])
			reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
			binary.BigEndian.PutUint16(reply[8:10], uint16(udpPort))
			_, _ = c.Write(reply)
			// 写入 1 个非 EOF 字节但不关闭控制连接
			_, _ = c.Write([]byte{0x00})
			<-releaseCtrl
		}()

		ta := ln.Addr().(*net.TCPAddr)
		ob, err := New(Config{Server: "127.0.0.1", Port: ta.Port, UDP: true})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		pc, err := ob.ListenPacket(context.Background())
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		defer pc.Close()
		defer close(releaseCtrl)

		// 等待监控 goroutine 读走控制连接上的 1 字节
		time.Sleep(50 * time.Millisecond)

		if _, err := pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err != nil {
			t.Fatalf("CORE-08: UDP session was prematurely closed after non-EOF byte on ctrl conn: %v", err)
		}
	})
}
