// 最小 AnyTLS + REALITY 测试客户端（供 scripts/dev/e2e-a1.sh 在容器内运行）。
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	xreality "github.com/xtls/xray-core/transport/internet/reality"

	"zproxy/internal/core/proto/anytls"
)

func main() {
	server := flag.String("server", "", "host:port")
	sni := flag.String("sni", "www.microsoft.com", "REALITY SNI")
	pbk := flag.String("pbk", "", "REALITY public key (raw url base64)")
	sid := flag.String("sid", "", "REALITY short id (hex)")
	password := flag.String("password", "", "AnyTLS password")
	mode := flag.String("mode", "tcp", "tcp | udp")
	flag.Parse()

	if *server == "" || *pbk == "" || *password == "" {
		fmt.Fprintln(os.Stderr, "server, pbk, and password are required")
		os.Exit(2)
	}

	pubBytes, err := base64.RawURLEncoding.DecodeString(*pbk)
	if err != nil || len(pubBytes) != 32 {
		fmt.Fprintf(os.Stderr, "invalid pbk: %v\n", err)
		os.Exit(2)
	}
	sidBytes, err := hex.DecodeString(*sid)
	if err != nil || len(sidBytes) > 8 {
		fmt.Fprintf(os.Stderr, "invalid sid: %v\n", err)
		os.Exit(2)
	}

	host, portStr, err := net.SplitHostPort(*server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid server: %v\n", err)
		os.Exit(2)
	}
	portNum, _ := strconv.Atoi(portStr)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	rawConn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", *server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial %s: %v\n", *server, err)
		os.Exit(1)
	}
	defer rawConn.Close()

	rCfg := &xreality.Config{
		ServerName:  *sni,
		PublicKey:   pubBytes,
		ShortId:     sidBytes,
		Fingerprint: "chrome",
	}
	rConn, err := xreality.UClient(rawConn, rCfg, ctx, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(portNum)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "reality handshake failed: %v\n", err)
		os.Exit(1)
	}
	defer rConn.Close()
	_ = rConn.SetDeadline(time.Now().Add(40 * time.Second))

	// AnyTLS 认证首包：32B sha256(password) + 2B padLen + pad
	h := sha256.Sum256([]byte(*password))
	hdr := make([]byte, 34+16)
	copy(hdr[:32], h[:])
	binary.BigEndian.PutUint16(hdr[32:34], 16)
	if _, err := rConn.Write(hdr); err != nil {
		fmt.Fprintf(os.Stderr, "write anytls auth: %v\n", err)
		os.Exit(1)
	}

	// 发送 CmdSettings
	if err := anytls.WriteFrame(rConn, anytls.Frame{
		Command: anytls.CmdSettings,
		Data:    []byte("v=2\nclient=zproxy-a1-e2e/1.0\npadding-md5=00000000000000000000000000000000"),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "write settings: %v\n", err)
		os.Exit(1)
	}

	switch *mode {
	case "tcp":
		if err := runTCP5MB(rConn); err != nil {
			fmt.Fprintf(os.Stderr, "tcp mode failed: %v\n", err)
			os.Exit(1)
		}
	case "udp":
		if err := runUDPDNS(rConn); err != nil {
			fmt.Fprintf(os.Stderr, "udp mode failed: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", *mode)
		os.Exit(2)
	}
}

func encodeSocksDomain(host string, port uint16) []byte {
	b := make([]byte, 0, 4+len(host))
	b = append(b, 0x03, byte(len(host)))
	b = append(b, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	b = append(b, p[:]...)
	return b
}

// streamConn 将单条 AnyTLS stream 包装为 net.Conn，供上层 crypto/tls 使用。
type streamConn struct {
	rConn net.Conn
	sid   uint32
	rbuf  bytes.Buffer
}

func (s *streamConn) Read(p []byte) (int, error) {
	for s.rbuf.Len() == 0 {
		fr, err := anytls.ReadFrame(s.rConn)
		if err != nil {
			return 0, err
		}
		switch fr.Command {
		case anytls.CmdPSH:
			if fr.StreamID == s.sid {
				s.rbuf.Write(fr.Data)
			}
		case anytls.CmdFIN:
			if fr.StreamID == s.sid {
				return 0, io.EOF
			}
		case anytls.CmdAlert:
			return 0, fmt.Errorf("server alert: %s", string(fr.Data))
		}
	}
	return s.rbuf.Read(p)
}

func (s *streamConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 16384 {
			n = 16384
		}
		if err := anytls.WriteFrame(s.rConn, anytls.Frame{
			Command:  anytls.CmdPSH,
			StreamID: s.sid,
			Data:     p[:n],
		}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *streamConn) Close() error                       { return nil }
func (s *streamConn) LocalAddr() net.Addr                { return s.rConn.LocalAddr() }
func (s *streamConn) RemoteAddr() net.Addr               { return s.rConn.RemoteAddr() }
func (s *streamConn) SetDeadline(t time.Time) error      { return s.rConn.SetDeadline(t) }
func (s *streamConn) SetReadDeadline(t time.Time) error  { return s.rConn.SetReadDeadline(t) }
func (s *streamConn) SetWriteDeadline(t time.Time) error { return s.rConn.SetWriteDeadline(t) }

func runTCP5MB(rConn net.Conn) error {
	if err := anytls.WriteFrame(rConn, anytls.Frame{Command: anytls.CmdSYN, StreamID: 1}); err != nil {
		return err
	}
	if err := anytls.WriteFrame(rConn, anytls.Frame{
		Command:  anytls.CmdPSH,
		StreamID: 1,
		Data:     encodeSocksDomain("speed.cloudflare.com", 443),
	}); err != nil {
		return err
	}

	sc := &streamConn{rConn: rConn, sid: 1}
	tlsConn := tls.Client(sc, &tls.Config{ServerName: "speed.cloudflare.com"})
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("inner tls handshake: %w", err)
	}
	defer tlsConn.Close()

	reqStr := "GET /__down?bytes=5000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return fmt.Errorf("read http response: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return err
	}
	if n != 5000000 {
		return fmt.Errorf("downloaded %d bytes, want 5000000", n)
	}
	_ = anytls.WriteFrame(rConn, anytls.Frame{Command: anytls.CmdFIN, StreamID: 1})
	return nil
}

func runUDPDNS(rConn net.Conn) error {
	if err := anytls.WriteFrame(rConn, anytls.Frame{Command: anytls.CmdSYN, StreamID: 2}); err != nil {
		return err
	}
	dnsQ := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	// SocksAddr(sp.v2.udp-over-tcp.arpa:0) + UoT v2 connect(1) + SocksAddr(1.1.1.1:53) + len + dnsQ
	pkt := encodeSocksDomain(anytls.UoTV2MagicAddress, 0)
	pkt = append(pkt, 1, 0x01, 1, 1, 1, 1, 0, 53)
	pkt = append(pkt, byte(len(dnsQ)>>8), byte(len(dnsQ)))
	pkt = append(pkt, dnsQ...)

	if err := anytls.WriteFrame(rConn, anytls.Frame{Command: anytls.CmdPSH, StreamID: 2, Data: pkt}); err != nil {
		return err
	}

	sc := &streamConn{rConn: rConn, sid: 2}
	var lenBuf [2]byte
	if _, err := io.ReadFull(sc, lenBuf[:]); err != nil {
		return fmt.Errorf("read uot len: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(sc, resp); err != nil {
		return fmt.Errorf("read uot dns payload: %w", err)
	}
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != 0x1234 || (binary.BigEndian.Uint16(resp[2:4])&0x8000) == 0 || binary.BigEndian.Uint16(resp[6:8]) < 1 {
		return fmt.Errorf("invalid dns response (%d bytes)", len(resp))
	}
	_ = anytls.WriteFrame(rConn, anytls.Frame{Command: anytls.CmdFIN, StreamID: 2})
	return nil
}
