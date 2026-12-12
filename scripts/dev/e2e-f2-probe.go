//go:build ignore

// F2b 多协议平滑升级压测工具：
// 同时对 Forward(TCP/UDP)、VLESS(Xray)、Socks5(TCP/UDP)、SS2022(TCP/UDP)、AnyTLS(TCP)
// 发起每秒 50 个新建连接 + 活跃 2 MiB 慢速下载，并对官方 Hysteria2 客户端测量断流重连耗时。
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"zproxy/internal/core/proto/anytls"
)

type probeStats struct {
	OK   int64 `json:"ok"`
	Fail int64 `json:"fail"`
}

type slowResult struct {
	OK    bool   `json:"ok"`
	Bytes int    `json:"bytes"`
	Err   string `json:"err,omitempty"`
}

type report struct {
	Slow           map[string]slowResult `json:"slow"`
	Probes         map[string]probeStats `json:"probes"`
	Hy2ReconnectMs int64                 `json:"hy2_reconnect_ms"`
	Hy2SawDrop     bool                  `json:"hy2_saw_drop"`
}

func main() {
	agentHost := flag.String("agent", "zproxy-f2-agent", "agent hostname")
	targetHost := flag.String("target", "zproxy-f2-target", "target hostname")
	targetHTTPPort := flag.Int("target-http", 8080, "target http port")
	targetUDPPort := flag.Int("target-udp", 8081, "target udp echo port")
	fwdTCPPort := flag.Int("fwd-tcp", 18280, "forward tcp port")
	fwdUDPPort := flag.Int("fwd-udp", 18281, "forward udp port")
	vlessPort := flag.Int("vless", 18443, "vless port")
	vlessUUID := flag.String("vless-uuid", "", "vless user uuid")
	socksPort := flag.Int("socks5", 18108, "socks5 port")
	socksUser := flag.String("socks5-user", "", "socks5 username")
	socksPass := flag.String("socks5-pass", "", "socks5 password")
	ssPort := flag.Int("ss2022", 18388, "ss2022 port")
	ssServerKey := flag.String("ss2022-skey", "", "ss2022 server key")
	ssUserKey := flag.String("ss2022-ukey", "", "ss2022 user key")
	anytlsPort := flag.Int("anytls", 18444, "anytls port")
	anytlsPass := flag.String("anytls-pass", "", "anytls password")
	hy2Socks := flag.String("hy2-socks", "", "official hysteria2 client local socks5 addr")
	stopFile := flag.String("stop-file", "/tmp/f2-probe-stop", "stop signal file")
	readyFile := flag.String("ready-file", "/tmp/f2-probe-ready", "ready signal file")
	rate := flag.Int("rate", 50, "new connections per second per protocol")
	flag.Parse()

	uuidBytes, err := parseUUID(*vlessUUID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad uuid: %v\n", err)
		os.Exit(1)
	}

	ssMethod, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-256-gcm", *ssServerKey+":"+*ssUserKey, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad ss2022 key: %v\n", err)
		os.Exit(1)
	}

	targetAddr := net.JoinHostPort(*targetHost, strconv.Itoa(*targetHTTPPort))
	targetUDPAddr := net.JoinHostPort(*targetHost, strconv.Itoa(*targetUDPPort))

	httpGetOverConn := func(conn net.Conn, path string) ([]byte, error) {
		req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, *targetHost)
		if _, err := io.WriteString(conn, req); err != nil {
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return body, nil
	}

	// 1. Forward TCP
	fwdTCPGet := func(path string, timeout time.Duration) ([]byte, error) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(*agentHost, strconv.Itoa(*fwdTCPPort)), timeout)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(timeout))
		return httpGetOverConn(c, path)
	}

	// 2. Forward UDP
	fwdUDPPing := func(timeout time.Duration) error {
		c, err := net.DialTimeout("udp", net.JoinHostPort(*agentHost, strconv.Itoa(*fwdUDPPort)), timeout)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(timeout))
		if _, err := c.Write([]byte("PING")); err != nil {
			return err
		}
		var b [32]byte
		n, err := c.Read(b[:])
		if err != nil {
			return err
		}
		if string(b[:n]) != "PING" {
			return fmt.Errorf("bad udp echo %q", string(b[:n]))
		}
		return nil
	}

	// 3. VLESS TCP (Xray)
	vlessTCPGet := func(path string, timeout time.Duration) ([]byte, error) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(*agentHost, strconv.Itoa(*vlessPort)), timeout)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(timeout))

		var hdr bytes.Buffer
		hdr.WriteByte(0x00)
		hdr.Write(uuidBytes)
		hdr.WriteByte(0x00)
		hdr.WriteByte(0x01)
		_ = binary.Write(&hdr, binary.BigEndian, uint16(*targetHTTPPort))
		hdr.WriteByte(0x02)
		hdr.WriteByte(byte(len(*targetHost)))
		hdr.WriteString(*targetHost)
		req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, *targetHost)
		hdr.WriteString(req)
		if _, err := c.Write(hdr.Bytes()); err != nil {
			return nil, err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		var vh [2]byte
		if _, err := io.ReadFull(c, vh[:]); err != nil {
			return nil, err
		}
		if vh[1] > 0 {
			if _, err := io.CopyN(io.Discard, c, int64(vh[1])); err != nil {
				return nil, err
			}
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}

	// 4. Socks5 TCP
	socks5Handshake := func(addr, user, pass string, timeout time.Duration) (net.Conn, error) {
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Now().Add(timeout))
		if user != "" {
			if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
				c.Close()
				return nil, err
			}
			var r [2]byte
			if _, err := io.ReadFull(c, r[:]); err != nil || r[0] != 0x05 || r[1] != 0x02 {
				c.Close()
				return nil, fmt.Errorf("socks5 method resp %v err=%v", r, err)
			}
			auth := append([]byte{0x01, byte(len(user))}, []byte(user)...)
			auth = append(auth, byte(len(pass)))
			auth = append(auth, []byte(pass)...)
			if _, err := c.Write(auth); err != nil {
				c.Close()
				return nil, err
			}
			if _, err := io.ReadFull(c, r[:]); err != nil || r[1] != 0x00 {
				c.Close()
				return nil, fmt.Errorf("socks5 auth failed %v err=%v", r, err)
			}
		} else {
			if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
				c.Close()
				return nil, err
			}
			var r [2]byte
			if _, err := io.ReadFull(c, r[:]); err != nil || r[0] != 0x05 || r[1] != 0x00 {
				c.Close()
				return nil, fmt.Errorf("socks5 noauth resp %v err=%v", r, err)
			}
		}
		return c, nil
	}

	socks5ReadReply := func(c net.Conn) (net.IP, int, error) {
		var h [4]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return nil, 0, err
		}
		if h[1] != 0x00 {
			return nil, 0, fmt.Errorf("socks5 reply status %d", h[1])
		}
		var ip net.IP
		switch h[3] {
		case 0x01:
			var b [4]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return nil, 0, err
			}
			ip = net.IP(b[:])
		case 0x04:
			var b [16]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return nil, 0, err
			}
			ip = net.IP(b[:])
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return nil, 0, err
			}
			b := make([]byte, l[0])
			if _, err := io.ReadFull(c, b); err != nil {
				return nil, 0, err
			}
		}
		var p [2]byte
		if _, err := io.ReadFull(c, p[:]); err != nil {
			return nil, 0, err
		}
		return ip, int(binary.BigEndian.Uint16(p[:])), nil
	}

	socks5TCPGet := func(socksAddr, user, pass, path string, timeout time.Duration) ([]byte, error) {
		c, err := socks5Handshake(socksAddr, user, pass, timeout)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		var req bytes.Buffer
		req.Write([]byte{0x05, 0x01, 0x00, 0x03, byte(len(*targetHost))})
		req.WriteString(*targetHost)
		_ = binary.Write(&req, binary.BigEndian, uint16(*targetHTTPPort))
		if _, err := c.Write(req.Bytes()); err != nil {
			return nil, err
		}
		if _, _, err := socks5ReadReply(c); err != nil {
			return nil, err
		}
		return httpGetOverConn(c, path)
	}

	socks5UDPPing := func(timeout time.Duration) error {
		addr := net.JoinHostPort(*agentHost, strconv.Itoa(*socksPort))
		c, err := socks5Handshake(addr, *socksUser, *socksPass, timeout)
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return err
		}
		relayIP, relayPort, err := socks5ReadReply(c)
		if err != nil {
			return err
		}
		if relayIP == nil || relayIP.IsUnspecified() {
			ra := c.RemoteAddr().(*net.TCPAddr)
			relayIP = ra.IP
		}
		uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: relayIP, Port: relayPort})
		if err != nil {
			return err
		}
		defer uc.Close()
		_ = uc.SetDeadline(time.Now().Add(timeout))
		var pkt bytes.Buffer
		pkt.Write([]byte{0, 0, 0, 0x03, byte(len(*targetHost))})
		pkt.WriteString(*targetHost)
		_ = binary.Write(&pkt, binary.BigEndian, uint16(*targetUDPPort))
		pkt.WriteString("PING")
		if _, err := uc.Write(pkt.Bytes()); err != nil {
			return err
		}
		var resp [256]byte
		n, err := uc.Read(resp[:])
		if err != nil {
			return err
		}
		if !bytes.HasSuffix(resp[:n], []byte("PING")) {
			return fmt.Errorf("socks5 udp bad echo")
		}
		return nil
	}

	// 5. SS2022 TCP & UDP
	ssTCPGet := func(path string, timeout time.Duration) ([]byte, error) {
		raw, err := net.DialTimeout("tcp", net.JoinHostPort(*agentHost, strconv.Itoa(*ssPort)), timeout)
		if err != nil {
			return nil, err
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(timeout))
		dest := M.ParseSocksaddr(targetAddr)
		c, err := ssMethod.DialConn(raw, dest)
		if err != nil {
			return nil, err
		}
		return httpGetOverConn(c, path)
	}

	ssUDPPing := func(timeout time.Duration) error {
		raw, err := net.DialTimeout("udp", net.JoinHostPort(*agentHost, strconv.Itoa(*ssPort)), timeout)
		if err != nil {
			return err
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(timeout))
		pc := ssMethod.DialPacketConn(raw)
		dest := M.ParseSocksaddr(targetUDPAddr)
		b := buf.NewPacket()
		b.Resize(1024, 0)
		_, _ = b.Write([]byte("PING"))
		if err := pc.WritePacket(b, dest); err != nil {
			b.Release()
			return err
		}
		rb := buf.NewPacket()
		defer rb.Release()
		if _, err := pc.ReadPacket(rb); err != nil {
			return err
		}
		if string(rb.Bytes()) != "PING" {
			return fmt.Errorf("ss2022 udp bad echo %q", string(rb.Bytes()))
		}
		return nil
	}

	// 6. AnyTLS TCP
	passHash := sha256.Sum256([]byte(*anytlsPass))
	anytlsTCPGet := func(path string, timeout time.Duration) ([]byte, error) {
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(*agentHost, strconv.Itoa(*anytlsPort)), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
		})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))

		// 认证头: 32B sha256(password) + 2B paddingLen(0)
		auth := make([]byte, 34)
		copy(auth[:32], passHash[:])
		if _, err := conn.Write(auth); err != nil {
			return nil, err
		}
		// CmdSettings
		if err := anytls.WriteFrame(conn, anytls.Frame{
			Command: anytls.CmdSettings,
			Data:    []byte("v=2\nclient=f2probe\n"),
		}); err != nil {
			return nil, err
		}
		// CmdSYN (streamID=1) + SOCKS5 addr + HTTP request in CmdPSH
		if err := anytls.WriteFrame(conn, anytls.Frame{Command: anytls.CmdSYN, StreamID: 1}); err != nil {
			return nil, err
		}
		var payload bytes.Buffer
		payload.WriteByte(0x03)
		payload.WriteByte(byte(len(*targetHost)))
		payload.WriteString(*targetHost)
		_ = binary.Write(&payload, binary.BigEndian, uint16(*targetHTTPPort))
		payload.WriteString(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, *targetHost))
		if err := anytls.WriteFrame(conn, anytls.Frame{Command: anytls.CmdPSH, StreamID: 1, Data: payload.Bytes()}); err != nil {
			return nil, err
		}

		var respBuf bytes.Buffer
		contentLen := -1
		sep := -1
		for {
			fr, err := anytls.ReadFrame(conn)
			if err != nil {
				if err == io.EOF {
					break
				}
				return nil, err
			}
			if fr.Command == anytls.CmdPSH && fr.StreamID == 1 {
				respBuf.Write(fr.Data)
				b := respBuf.Bytes()
				if sep < 0 {
					sep = bytes.Index(b, []byte("\r\n\r\n"))
					if sep >= 0 {
						for _, line := range strings.Split(string(b[:sep]), "\r\n") {
							if strings.HasPrefix(strings.ToLower(line), "content-length:") {
								if n, perr := strconv.Atoi(strings.TrimSpace(line[len("content-length:"):])); perr == nil {
									contentLen = n
								}
							}
						}
					}
				}
				if sep >= 0 && contentLen >= 0 && len(b)-(sep+4) >= contentLen {
					break
				}
			} else if fr.Command == anytls.CmdFIN && fr.StreamID == 1 {
				break
			}
		}
		resp, err := http.ReadResponse(bufio.NewReader(&respBuf), nil)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}

	// 预热校验全部协议可用
	socksAddr := net.JoinHostPort(*agentHost, strconv.Itoa(*socksPort))
	checks := map[string]func() error{
		"fwd_tcp":    func() error { b, e := fwdTCPGet("/ping", 5*time.Second); if e != nil || string(b) != "OK" { return fmt.Errorf("%v %q", e, b) }; return nil },
		"fwd_udp":    func() error { return fwdUDPPing(5 * time.Second) },
		"vless_tcp":  func() error { b, e := vlessTCPGet("/ping", 5*time.Second); if e != nil || string(b) != "OK" { return fmt.Errorf("%v %q", e, b) }; return nil },
		"socks5_tcp": func() error { b, e := socks5TCPGet(socksAddr, *socksUser, *socksPass, "/ping", 5*time.Second); if e != nil || string(b) != "OK" { return fmt.Errorf("%v %q", e, b) }; return nil },
		"socks5_udp": func() error { return socks5UDPPing(5 * time.Second) },
		"ss2022_tcp": func() error { b, e := ssTCPGet("/ping", 5*time.Second); if e != nil || string(b) != "OK" { return fmt.Errorf("%v %q", e, b) }; return nil },
		"ss2022_udp": func() error { return ssUDPPing(5 * time.Second) },
		"anytls_tcp": func() error { b, e := anytlsTCPGet("/ping", 5*time.Second); if e != nil || string(b) != "OK" { return fmt.Errorf("%v %q", e, b) }; return nil },
	}
	if *hy2Socks != "" {
		checks["hy2_tcp"] = func() error {
			b, e := socks5TCPGet(*hy2Socks, "", "", "/ping", 5*time.Second)
			if e != nil || string(b) != "OK" {
				return fmt.Errorf("%v %q", e, b)
			}
			return nil
		}
	}
	for name, fn := range checks {
		if err := fn(); err != nil {
			fmt.Fprintf(os.Stderr, "warmup %s failed: %v\n", name, err)
			os.Exit(1)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 监控 stopFile
	go func() {
		for {
			if _, err := os.Stat(*stopFile); err == nil {
				cancel()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	var slowMu sync.Mutex
	slowRes := make(map[string]slowResult)
	var slowWG sync.WaitGroup
	startSlow := func(name string, fn func() ([]byte, error)) {
		slowWG.Add(1)
		go func() {
			defer slowWG.Done()
			b, err := fn()
			slowMu.Lock()
			if err != nil {
				slowRes[name] = slowResult{OK: false, Bytes: len(b), Err: err.Error()}
			} else {
				slowRes[name] = slowResult{OK: true, Bytes: len(b)}
			}
			slowMu.Unlock()
		}()
	}

	startSlow("fwd_tcp", func() ([]byte, error) { return fwdTCPGet("/slow", 30*time.Second) })
	startSlow("vless_tcp", func() ([]byte, error) { return vlessTCPGet("/slow", 30*time.Second) })
	startSlow("socks5_tcp", func() ([]byte, error) { return socks5TCPGet(socksAddr, *socksUser, *socksPass, "/slow", 30*time.Second) })
	startSlow("ss2022_tcp", func() ([]byte, error) { return ssTCPGet("/slow", 30*time.Second) })
	startSlow("anytls_tcp", func() ([]byte, error) { return anytlsTCPGet("/slow", 30*time.Second) })
	if *hy2Socks != "" {
		startSlow("hy2_tcp", func() ([]byte, error) { return socks5TCPGet(*hy2Socks, "", "", "/slow", 30*time.Second) })
	}

	// 每秒 50 个新建连接压测（interval = 1s / rate = 20ms）
	type atomicPair struct {
		ok   atomic.Int64
		fail atomic.Int64
	}
	probeNames := []string{"fwd_tcp", "fwd_udp", "vless_tcp", "socks5_tcp", "socks5_udp", "ss2022_tcp", "ss2022_udp", "anytls_tcp"}
	counters := make(map[string]*atomicPair, len(probeNames))
	for _, n := range probeNames {
		counters[n] = &atomicPair{}
	}

	interval := time.Second / time.Duration(*rate)
	var probeWG sync.WaitGroup
	for _, name := range probeNames {
		n := name
		fn := checks[n]
		cp := counters[n]
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			sem := make(chan struct{}, 64)
			var reqWG sync.WaitGroup
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					reqWG.Wait()
					return
				case <-t.C:
					select {
					case sem <- struct{}{}:
					default:
						continue
					}
					reqWG.Add(1)
					go func() {
						defer reqWG.Done()
						defer func() { <-sem }()
						t0 := time.Now().UTC()
						if err := fn(); err != nil {
							cp.fail.Add(1)
							fmt.Fprintf(os.Stderr, "PROBE_FAIL ts=%s dur=%s proto=%s err=%v\n", t0.Format(time.RFC3339Nano), time.Since(t0).Round(time.Millisecond), n, err)
						} else {
							cp.ok.Add(1)
						}
					}()
				}
			}
		}()
	}

	// 官方 Hysteria2 客户端重连耗时观测（每 50ms 探测一次）
	var hy2DropAt atomic.Int64
	var hy2RecoverMs atomic.Int64
	if *hy2Socks != "" {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			t := time.NewTicker(50 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					err := checks["hy2_tcp"]()
					if err != nil {
						hy2DropAt.CompareAndSwap(0, time.Now().UnixMilli())
					} else if dropped := hy2DropAt.Load(); dropped > 0 && hy2RecoverMs.Load() == 0 {
						hy2RecoverMs.Store(time.Now().UnixMilli() - dropped)
					}
				}
			}
		}()
	}

	// 预跑 1 秒后通知外层触发升级
	time.Sleep(1 * time.Second)
	_ = os.WriteFile(*readyFile, []byte("ready\n"), 0o644)

	slowWG.Wait()
	<-ctx.Done()
	probeWG.Wait()

	out := report{
		Slow:           slowRes,
		Probes:         make(map[string]probeStats, len(probeNames)),
		Hy2ReconnectMs: hy2RecoverMs.Load(),
		Hy2SawDrop:     hy2DropAt.Load() > 0,
	}
	for _, n := range probeNames {
		out.Probes[n] = probeStats{
			OK:   counters[n].ok.Load(),
			Fail: counters[n].fail.Load(),
		}
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
}

func parseUUID(s string) ([]byte, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return nil, fmt.Errorf("invalid uuid %q", s)
	}
	return b, nil
}
