//go:build linux

package snell

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestLinuxInetDiagTCPInfoAndSockDestroy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvPort := ln.Addr().(*net.TCPAddr).Port
	srvAccepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvAccepted <- c
		}
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.Close()

	srv := <-srvAccepted
	defer srv.Close()

	// 发送双向数据让内核填充 tcp_info 的 bytes_received / bytes_acked
	if _, err := cli.Write([]byte("hello-from-client-1234567890")); err != nil {
		t.Fatalf("cli write: %v", err)
	}
	buf := make([]byte, 64)
	if _, err := srv.Read(buf); err != nil {
		t.Fatalf("srv read: %v", err)
	}
	if _, err := srv.Write([]byte("hello-from-server-abcdefghij")); err != nil {
		t.Fatalf("srv write: %v", err)
	}
	if _, err := cli.Read(buf); err != nil {
		t.Fatalf("cli read: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	cliPort := cli.LocalAddr().(*net.TCPAddr).Port
	ports := map[int]struct{}{srvPort: {}}
	socks := enumerateSnellSockets(ports, nil)
	var found *rawSocket
	for i := range socks {
		if socks[i].network == "tcp" && socks[i].localPort == srvPort && socks[i].remotePort == cliPort {
			found = &socks[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected inet_diag to find tcp connection local=%d remote=%d, got %+v", srvPort, cliPort, socks)
	}
	t.Logf("inet_diag tcp_info bytes: up(bytes_received)=%d down(bytes_acked)=%d", found.up, found.down)
	if found.up == 0 || found.down == 0 {
		t.Fatalf("expected non-zero tcp_info bytes, got up=%d down=%d", found.up, found.down)
	}

	// 验证 SOCK_DESTROY 行为（在容器内有 CAP_NET_ADMIN 时应断开连接，否则记录内核返回错误）
	destroyErr := destroyTCPSocket(snellConnKey{
		network:    "tcp",
		localPort:  srvPort,
		remoteIP:   netip.MustParseAddr("127.0.0.1"),
		remotePort: cliPort,
	})
	if destroyErr != nil {
		t.Logf("SOCK_DESTROY returned: %v (expected if lacking CAP_NET_ADMIN or CONFIG_INET_DIAG_DESTROY)", destroyErr)
		if !errors.Is(destroyErr, syscall.EPERM) && !errors.Is(destroyErr, syscall.EACCES) && !errors.Is(destroyErr, syscall.EOPNOTSUPP) {
			t.Fatalf("unexpected SOCK_DESTROY error: %v", destroyErr)
		}
		return
	}
	t.Logf("SOCK_DESTROY succeeded on this kernel!")

	// SOCK_DESTROY 成功后，对端读应迅速返回 EOF / ECONNRESET
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rerr := cli.Read(buf)
	if rerr == nil {
		t.Fatalf("expected client read error after SOCK_DESTROY, got nil")
	}
	if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, syscall.ECONNRESET) {
		t.Logf("client read returned after SOCK_DESTROY: %v", rerr)
	}
}
