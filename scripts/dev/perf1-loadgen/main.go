//go:build perf1tool

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/wire"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: perf1-loadgen <sink|agent-idle-tcp|agent-udp|throughput|master-bench> [flags]")
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "sink":
		err = runSink(args)
	case "agent-idle-tcp":
		err = runAgentIdleTCP(args)
	case "agent-udp":
		err = runAgentUDP(args)
	case "throughput":
		err = runThroughput(args)
	case "master-bench":
		err = runMasterBench(args)
	default:
		err = fmt.Errorf("unknown subcommand %q", sub)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// ---------- sink ----------

func runSink(args []string) error {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	echoAddr := fs.String("echo", ":9001", "TCP idle-echo addr")
	dlAddr := fs.String("dl", ":9002", "TCP download stream addr")
	udpAddr := fs.String("udp", ":9003", "UDP echo addr")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	echoLn, err := net.Listen("tcp", *echoAddr)
	if err != nil {
		return err
	}
	defer echoLn.Close()

	dlLn, err := net.Listen("tcp", *dlAddr)
	if err != nil {
		return err
	}
	defer dlLn.Close()

	udpConn, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		return err
	}
	defer udpConn.Close()

	go func() {
		<-ctx.Done()
		_ = echoLn.Close()
		_ = dlLn.Close()
		_ = udpConn.Close()
	}()

	// TCP echo/hold server
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [64]byte
				for {
					n, err := conn.Read(b[:])
					if n > 0 {
						_, _ = conn.Write(b[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// TCP high-speed download stream server
	dlChunk := make([]byte, 64*1024)
	for i := range dlChunk {
		dlChunk[i] = byte(i)
	}
	go func() {
		for {
			c, err := dlLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					if _, err := conn.Write(dlChunk); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// UDP echo server
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(buf[:n], addr)
		}
	}()

	fmt.Println("SINK_READY")
	<-ctx.Done()
	return nil
}

// ---------- SOCKS5 helpers ----------

func socks5Dial(proxyAddr, user, pass, targetHost string, targetPort int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if err := socks5Handshake(c, user, pass); err != nil {
		c.Close()
		return nil, err
	}
	// CONNECT request
	req := buildSocks5Req(0x01, targetHost, targetPort)
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	if _, _, err := readSocks5Reply(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func socks5Handshake(c net.Conn, user, pass string) error {
	if user != "" {
		if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			return err
		}
		var resp [2]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			return err
		}
		if resp[0] != 0x05 || resp[1] != 0x02 {
			return fmt.Errorf("socks5 auth method rejected: %v", resp)
		}
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 0x01, byte(len(user)))
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		if _, err := c.Write(buf); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			return err
		}
		if resp[1] != 0x00 {
			return fmt.Errorf("socks5 auth failed: %v", resp)
		}
		return nil
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return fmt.Errorf("socks5 no-auth rejected: %v", resp)
	}
	return nil
}

func buildSocks5Req(cmd byte, host string, port int) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x05, cmd, 0x00})
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(0x01)
			buf.Write(ip4)
		} else {
			buf.WriteByte(0x04)
			buf.Write(ip.To16())
		}
	} else {
		buf.WriteByte(0x03)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	buf.Write(p[:])
	return buf.Bytes()
}

func readSocks5Reply(c net.Conn) (string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[1] != 0x00 {
		return "", 0, fmt.Errorf("socks5 reply status %d", hdr[1])
	}
	var host string
	switch hdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return "", 0, err
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(c, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	default:
		return "", 0, fmt.Errorf("unknown atyp %d", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb[:])), nil
}

// ---------- agent-idle-tcp ----------

func runAgentIdleTCP(args []string) error {
	fs := flag.NewFlagSet("agent-idle-tcp", flag.ExitOnError)
	proxyAddr := fs.String("proxy", "", "socks5 proxy host:port")
	user := fs.String("user", "", "socks5 user")
	pass := fs.String("pass", "", "socks5 pass")
	target := fs.String("target", "", "target host:port")
	n := fs.Int("n", 1000, "connection count")
	hold := fs.Duration("hold", 20*time.Second, "hold duration after all connected")
	_ = fs.Parse(args)

	tHost, tPortStr, err := net.SplitHostPort(*target)
	if err != nil {
		return err
	}
	tPort, _ := strconv.Atoi(tPortStr)

	conns := make([]net.Conn, *n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	var okCount atomic.Int64
	var failCount atomic.Int64

	for i := 0; i < *n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := socks5Dial(*proxyAddr, *user, *pass, tHost, tPort)
			if err != nil {
				failCount.Add(1)
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte{'P'}); err != nil {
				c.Close()
				failCount.Add(1)
				return
			}
			var b [1]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				c.Close()
				failCount.Add(1)
				return
			}
			_ = c.SetDeadline(time.Time{})
			conns[idx] = c
			okCount.Add(1)
		}(i)
	}
	wg.Wait()
	fmt.Printf("IDLE_TCP_READY ok=%d fail=%d\n", okCount.Load(), failCount.Load())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(*hold):
	}
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
	return nil
}

// ---------- agent-udp ----------

func runAgentUDP(args []string) error {
	fs := flag.NewFlagSet("agent-udp", flag.ExitOnError)
	proxyAddr := fs.String("proxy", "", "socks5 proxy host:port")
	user := fs.String("user", "", "socks5 user")
	pass := fs.String("pass", "", "socks5 pass")
	target := fs.String("target", "", "target host:port")
	n := fs.Int("n", 200, "udp session count")
	hold := fs.Duration("hold", 20*time.Second, "hold duration")
	_ = fs.Parse(args)

	pHost, _, err := net.SplitHostPort(*proxyAddr)
	if err != nil {
		return err
	}
	tHost, tPortStr, err := net.SplitHostPort(*target)
	if err != nil {
		return err
	}
	tPort, _ := strconv.Atoi(tPortStr)
	tIPs, err := net.LookupIP(tHost)
	if err != nil || len(tIPs) == 0 {
		return fmt.Errorf("resolve %s: %v", tHost, err)
	}
	var tIP4 net.IP
	for _, ip := range tIPs {
		if ip4 := ip.To4(); ip4 != nil {
			tIP4 = ip4
			break
		}
	}
	if tIP4 == nil {
		return fmt.Errorf("no ipv4 for %s", tHost)
	}

	// Build SOCKS5 UDP packet header + payload
	pkt := make([]byte, 10+32)
	pkt[3] = 0x01
	copy(pkt[4:8], tIP4)
	binary.BigEndian.PutUint16(pkt[8:10], uint16(tPort))
	copy(pkt[10:], []byte("zproxy-perf1-udp-ping-payload!!"))

	type udpSess struct {
		tcp net.Conn
		udp *net.UDPConn
	}
	sessions := make([]*udpSess, *n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	var okCount atomic.Int64
	var failCount atomic.Int64

	for i := 0; i < *n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			tc, err := net.DialTimeout("tcp", *proxyAddr, 10*time.Second)
			if err != nil {
				failCount.Add(1)
				return
			}
			if err := socks5Handshake(tc, *user, *pass); err != nil {
				tc.Close()
				failCount.Add(1)
				return
			}
			if _, err := tc.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
				tc.Close()
				failCount.Add(1)
				return
			}
			rHost, rPort, err := readSocks5Reply(tc)
			if err != nil {
				tc.Close()
				failCount.Add(1)
				return
			}
			if rHost == "0.0.0.0" || rHost == "::" || rHost == "" {
				rHost = pHost
			}
			raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(rHost, strconv.Itoa(rPort)))
			if err != nil {
				tc.Close()
				failCount.Add(1)
				return
			}
			uc, err := net.DialUDP("udp", nil, raddr)
			if err != nil {
				tc.Close()
				failCount.Add(1)
				return
			}
			_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := uc.Write(pkt); err != nil {
				uc.Close()
				tc.Close()
				failCount.Add(1)
				return
			}
			var rbuf [256]byte
			if _, err := uc.Read(rbuf[:]); err != nil {
				uc.Close()
				tc.Close()
				failCount.Add(1)
				return
			}
			_ = uc.SetDeadline(time.Time{})
			sessions[idx] = &udpSess{tcp: tc, udp: uc}
			okCount.Add(1)
		}(i)
	}
	wg.Wait()
	fmt.Printf("UDP_READY ok=%d fail=%d\n", okCount.Load(), failCount.Load())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	end := time.After(*hold)
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()
	var rbuf [256]byte
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-end:
			break loop
		case <-tick.C:
			for _, s := range sessions {
				if s == nil {
					continue
				}
				_, _ = s.udp.Write(pkt)
				_ = s.udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				_, _ = s.udp.Read(rbuf[:])
			}
		}
	}
	for _, s := range sessions {
		if s != nil {
			_ = s.udp.Close()
			_ = s.tcp.Close()
		}
	}
	return nil
}

// ---------- throughput ----------

func runThroughput(args []string) error {
	fs := flag.NewFlagSet("throughput", flag.ExitOnError)
	proxyAddr := fs.String("proxy", "", "socks5 proxy host:port")
	user := fs.String("user", "", "socks5 user")
	pass := fs.String("pass", "", "socks5 pass")
	target := fs.String("target", "", "target host:port")
	streams := fs.Int("streams", 1, "concurrent streams")
	dur := fs.Duration("dur", 6*time.Second, "measurement duration")
	_ = fs.Parse(args)

	tHost, tPortStr, err := net.SplitHostPort(*target)
	if err != nil {
		return err
	}
	tPort, _ := strconv.Atoi(tPortStr)

	conns := make([]net.Conn, 0, *streams)
	for i := 0; i < *streams; i++ {
		c, err := socks5Dial(*proxyAddr, *user, *pass, tHost, tPort)
		if err != nil {
			for _, x := range conns {
				x.Close()
			}
			return fmt.Errorf("dial stream %d: %w", i, err)
		}
		conns = append(conns, c)
	}

	var totalBytes atomic.Int64
	done := make(chan struct{})
	var wg sync.WaitGroup
	start := time.Now()
	for _, c := range conns {
		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			buf := make([]byte, 64*1024)
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					totalBytes.Add(int64(n))
				}
				if err != nil {
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		}(c)
	}

	time.Sleep(*dur)
	close(done)
	for _, c := range conns {
		_ = c.Close()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	bytesRead := totalBytes.Load()
	mbps := float64(bytesRead) * 8 / elapsed / 1e6
	mBps := float64(bytesRead) / elapsed / (1024 * 1024)
	out, _ := json.Marshal(map[string]any{
		"streams": *streams,
		"bytes":   bytesRead,
		"elapsed": elapsed,
		"mbps":    mbps,
		"MBps":    mBps,
	})
	fmt.Println(string(out))
	return nil
}

// ---------- master-bench ----------

func runMasterBench(args []string) error {
	fs := flag.NewFlagSet("master-bench", flag.ExitOnError)
	masterURL := fs.String("master", "http://127.0.0.1:8080", "master base URL")
	pass := fs.String("pass", "zproxy-perf1-pass-2026", "admin password")
	nodesN := fs.Int("nodes", 20, "simulated node count")
	usersN := fs.Int("users", 500, "simulated user count")
	dur := fs.Duration("dur", 20*time.Second, "reporting duration")
	reportInt := fs.Duration("report-interval", 2*time.Second, "traffic/heartbeat interval per node")
	_ = fs.Parse(args)

	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 30 * time.Second}

	apiDo := func(method, path string, body any) ([]byte, int, error) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, *masterURL+path, r)
		if err != nil {
			return nil, 0, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return b, resp.StatusCode, nil
	}

	// Login
	if b, st, err := apiDo("POST", "/api/auth/login", map[string]string{
		"username": "admin",
		"password": *pass,
	}); err != nil || st != 200 {
		return fmt.Errorf("login failed: st=%d err=%v body=%s", st, err, string(b))
	}

	// Create users
	userIDs := make([]int64, 0, *usersN)
	var subTokens []string
	for i := 0; i < *usersN; i++ {
		b, st, err := apiDo("POST", "/api/users", map[string]any{
			"name": fmt.Sprintf("perf-u-%04d", i+1),
		})
		if err != nil || (st != 200 && st != 201) {
			return fmt.Errorf("create user %d: st=%d err=%v body=%s", i, st, err, string(b))
		}
		var u struct {
			ID       int64  `json:"id"`
			SubToken string `json:"sub_token"`
		}
		_ = json.Unmarshal(b, &u)
		userIDs = append(userIDs, u.ID)
		if i < 20 && u.SubToken != "" {
			subTokens = append(subTokens, u.SubToken)
		}
	}

	// Create nodes + 1 socks5 inbound per node bound to all users
	type simNode struct {
		id         int64
		token      string
		inboundTag string
	}
	nodes := make([]simNode, 0, *nodesN)
	for i := 0; i < *nodesN; i++ {
		b, st, err := apiDo("POST", "/api/nodes", map[string]any{
			"name":    fmt.Sprintf("perf-node-%02d", i+1),
			"address": fmt.Sprintf("10.99.0.%d", i+10),
		})
		if err != nil || (st != 200 && st != 201) {
			return fmt.Errorf("create node %d: st=%d err=%v body=%s", i, st, err, string(b))
		}
		var nr struct {
			Node struct {
				ID int64 `json:"id"`
			} `json:"node"`
			ID    int64  `json:"id"`
			Token string `json:"token"`
		}
		_ = json.Unmarshal(b, &nr)
		nid := nr.Node.ID
		if nid == 0 {
			nid = nr.ID
		}
		tag := fmt.Sprintf("socks-%02d", i+1)
		ibBody := map[string]any{
			"tag":      tag,
			"protocol": "socks5",
			"port":     20000 + i,
			"enabled":  true,
			"settings": map[string]any{},
			"user_ids": userIDs,
		}
		ibResp, st, err := apiDo("POST", fmt.Sprintf("/api/nodes/%d/inbounds", nid), ibBody)
		if err != nil || (st != 200 && st != 201) {
			return fmt.Errorf("create inbound on node %d: st=%d err=%v body=%s", nid, st, err, string(ibResp))
		}
		nodes = append(nodes, simNode{id: nid, token: nr.Token, inboundTag: tag})
	}
	fmt.Printf("MASTER_SEEDED nodes=%d users=%d\n", len(nodes), len(userIDs))

	wsURL := strings.Replace(*masterURL, "http://", "ws://", 1) + wire.AgentWSPath
	ctx, cancel := context.WithTimeout(context.Background(), *dur+15*time.Second)
	defer cancel()

	var reportsSent atomic.Int64
	var reportsAcked atomic.Int64
	var wg sync.WaitGroup
	stopSim := make(chan struct{})

	for idx, n := range nodes {
		wg.Add(1)
		go func(nodeIdx int, sn simNode) {
			defer wg.Done()
			hdr := http.Header{}
			hdr.Set("Authorization", "Bearer "+sn.token)
			c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
			if err != nil {
				fmt.Fprintf(os.Stderr, "node %d ws dial failed: %v\n", sn.id, err)
				return
			}
			defer c.Close(websocket.StatusNormalClosure, "done")
			c.SetReadLimit(16 * 1024 * 1024)

			sendMsg := func(typ wire.Type, data any) error {
				b, err := wire.Encode(typ, "", data)
				if err != nil {
					return err
				}
				return c.Write(ctx, websocket.MessageText, b)
			}
			_ = sendMsg(wire.TypeHello, wire.Hello{
				AgentVersion:    "perf1-sim",
				ProtocolVersion: wire.ProtocolVersion,
				SysInfo: wire.SysInfo{
					Hostname: fmt.Sprintf("perf-node-%02d", nodeIdx+1),
					OS:       "linux",
					Arch:     "amd64",
					CPUCores: 2,
					MemTotal: 512 * 1024 * 1024,
				},
				Capabilities: []string{wire.CapRouting},
			})

			// Reader goroutine
			go func() {
				for {
					_, msg, err := c.Read(ctx)
					if err != nil {
						return
					}
					var env wire.Envelope
					if json.Unmarshal(msg, &env) != nil {
						continue
					}
					switch env.Type {
					case wire.TypeConfigApply:
						var ca wire.ConfigApply
						_ = json.Unmarshal(env.Data, &ca)
						_ = sendMsg(wire.TypeConfigResult, wire.ConfigResult{
							Revision: ca.Revision,
							OK:       true,
						})
					case wire.TypeTrafficAck:
						reportsAcked.Add(1)
					}
				}
			}()

			// Build traffic items: each node reports 50 users per cycle (20 nodes * 50 = 1000 items/cycle across all 500 users)
			perNodeUsers := 50
			if len(userIDs) < perNodeUsers {
				perNodeUsers = len(userIDs)
			}
			var seq uint64
			tick := time.NewTicker(*reportInt)
			defer tick.Stop()
			for {
				select {
				case <-stopSim:
					return
				case <-ctx.Done():
					return
				case <-tick.C:
					seq++
					nowSec := time.Now().Unix()
					items := make([]wire.TrafficItem, 0, perNodeUsers)
					startU := (nodeIdx * 25) % len(userIDs)
					for j := 0; j < perNodeUsers; j++ {
						uid := userIDs[(startU+j)%len(userIDs)]
						items = append(items, wire.TrafficItem{
							UserID:      uid,
							InboundTag:  sn.inboundTag,
							Up:          4096 + uint64(j*128),
							Down:        32768 + uint64(j*1024),
							PeakUpBps:   2048,
							PeakDownBps: 16384,
						})
					}
					_ = sendMsg(wire.TypeHeartbeat, wire.Heartbeat{
						Time:       nowSec,
						Uptime:     int64(seq * 2),
						CPUPct:     12.5,
						MemUsed:    128 * 1024 * 1024,
						MemTotal:   512 * 1024 * 1024,
						ProxyConns: perNodeUsers * 2,
						NetRxBps:   1024 * 1024,
						NetTxBps:   256 * 1024,
					})
					if err := sendMsg(wire.TypeTrafficReport, wire.TrafficReport{
						Seq:   seq,
						Time:  nowSec,
						Items: items,
					}); err == nil {
						reportsSent.Add(1)
					}
				}
			}
		}(idx, n)
	}

	// Let reporting run for dur
	time.Sleep(*dur)

	// Measure page queries & subscriptions while load is active
	measure := func(name, path string, iters int) map[string]any {
		lat := make([]float64, 0, iters)
		var totalBytes int64
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			b, st, err := apiDo("GET", path, nil)
			ms := float64(time.Since(t0).Microseconds()) / 1000.0
			if err != nil || st != 200 {
				fmt.Fprintf(os.Stderr, "query %s failed: st=%d err=%v\n", name, st, err)
				continue
			}
			lat = append(lat, ms)
			totalBytes += int64(len(b))
		}
		sort.Float64s(lat)
		p50, p95 := 0.0, 0.0
		if len(lat) > 0 {
			p50 = lat[len(lat)/2]
			p95 = lat[int(float64(len(lat)-1)*0.95)]
		}
		return map[string]any{
			"name":      name,
			"count":     len(lat),
			"p50_ms":    p50,
			"p95_ms":    p95,
			"avg_bytes": totalBytes / int64(max(1, len(lat))),
		}
	}

	now := time.Now().Unix()
	from := now - 86400
	results := []map[string]any{
		measure("nodes_list", "/api/nodes", 20),
		measure("stats_overview", "/api/stats/overview", 20),
		measure("stats_traffic", fmt.Sprintf("/api/stats/traffic?granularity=hour&from=%d&to=%d", from, now), 20),
		measure("audit_logs", "/api/audit-logs?limit=50", 20),
	}
	if len(subTokens) > 0 {
		tok := subTokens[0]
		results = append(results,
			measure("sub_clash", "/sub/"+tok+"?target=clash", 15),
			measure("sub_singbox", "/sub/"+tok+"?target=singbox", 15),
			measure("sub_uri", "/sub/"+tok+"?target=uri", 15),
			measure("sub_surge", "/sub/"+tok+"?target=surge", 15),
		)
	}

	close(stopSim)
	wg.Wait()

	summary, _ := json.MarshalIndent(map[string]any{
		"reports_sent":  reportsSent.Load(),
		"reports_acked": reportsAcked.Load(),
		"queries":       results,
	}, "", "  ")
	fmt.Println("MASTER_BENCH_RESULT=" + string(summary))
	return nil
}
