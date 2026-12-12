// lowmem1-loadgen: 小内存端到端压测工具（支持 echo target 与多协议长连接限速压测）。
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type protoStats struct {
	BytesSent                 int64 `json:"bytes_sent"`
	BytesRecv                 int64 `json:"bytes_recv"`
	DisconnectsOutsideUpgrade int64 `json:"disconnects_outside_upgrade"`
	DisconnectsDuringUpgrade  int64 `json:"disconnects_during_upgrade"`
	DialErrorsOutsideUpgrade  int64 `json:"dial_errors_outside_upgrade"`
	DialErrorsDuringUpgrade   int64 `json:"dial_errors_during_upgrade"`
}

type report struct {
	DurationSec               float64                `json:"duration_sec"`
	TotalBytesSent            int64                  `json:"total_bytes_sent"`
	TotalBytesRecv            int64                  `json:"total_bytes_recv"`
	TotalBytes                int64                  `json:"total_bytes"`
	ThroughputMBps            float64                `json:"throughput_mbps"`
	OneWayMBps                float64                `json:"one_way_mbps"`
	DisconnectsOutsideUpgrade int64                  `json:"disconnects_outside_upgrade"`
	DisconnectsDuringUpgrade  int64                  `json:"disconnects_during_upgrade"`
	DialErrorsOutsideUpgrade  int64                  `json:"dial_errors_outside_upgrade"`
	PerProto                  map[string]*protoStats `json:"per_proto"`
}

func main() {
	mode := flag.String("mode", "load", "target | load")
	listen := flag.String("listen", ":19000", "target TCP echo listen addr")
	tlsListen := flag.String("tls-listen", ":19443", "target local TLS server listen addr (for REALITY dest)")
	proxies := flag.String("proxies", "", "comma-separated proto=host:port SOCKS5 endpoints")
	target := flag.String("target", "", "echo target host:port")
	connsPerProto := flag.Int("conns-per-proto", 10, "concurrent long-lived connections per protocol")
	rateMBps := flag.Float64("rate-mbps", 5.2, "target uplink rate in MB/s (echoed 1:1)")
	durationSec := flag.Int("duration", 120, "load duration in seconds")
	upgradeFlag := flag.String("upgrade-flag", "", "path to file indicating upgrade window is active")
	reportPath := flag.String("report", "", "output JSON report path")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch *mode {
	case "target":
		runTarget(ctx, *listen, *tlsListen)
	case "load":
		runLoad(ctx, *proxies, *target, *connsPerProto, *rateMBps, time.Duration(*durationSec)*time.Second, *upgradeFlag, *reportPath)
	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
		os.Exit(2)
	}
}

func runTarget(ctx context.Context, listenAddr, tlsAddr string) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "target listen %s: %v\n", listenAddr, err)
		os.Exit(1)
	}
	defer ln.Close()

	// 可选本地 TLS 服务（供 VLESS REALITY 本地 dest 使用，不依赖外网）
	if tlsAddr != "" {
		cert, err := selfSignedCert("lowmem-dest.local")
		if err != nil {
			fmt.Fprintf(os.Stderr, "selfSignedCert: %v\n", err)
			os.Exit(1)
		}
		tln, err := tls.Listen("tcp", tlsAddr, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "target tls listen %s: %v\n", tlsAddr, err)
			os.Exit(1)
		}
		defer tln.Close()
		go func() {
			<-ctx.Done()
			_ = tln.Close()
		}()
		go func() {
			for {
				c, err := tln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
				}(c)
			}
		}()
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	fmt.Printf("lowmem1-target listening tcp=%s tls=%s\n", listenAddr, tlsAddr)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(conn net.Conn) {
			defer conn.Close()
			buf := make([]byte, 32*1024)
			for {
				n, rerr := conn.Read(buf)
				if n > 0 {
					if _, werr := conn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}(c)
	}
}

func selfSignedCert(cn string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}

func isUpgrading(flagPath string) bool {
	if flagPath == "" {
		return false
	}
	_, err := os.Stat(flagPath)
	return err == nil
}

func dialSOCKS5(ctx context.Context, proxyAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Greeting: NO AUTH
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var gResp [2]byte
	if _, err := io.ReadFull(conn, gResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if gResp[0] != 0x05 || gResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting failed: %v", gResp)
	}

	// CONNECT
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rHdr [4]byte
	if _, err := io.ReadFull(conn, rHdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rHdr[0] != 0x05 || rHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect rejected: code=%d", rHdr[1])
	}
	switch rHdr[3] {
	case 0x01:
		var skip [6]byte
		_, err = io.ReadFull(conn, skip[:])
	case 0x04:
		var skip [18]byte
		_, err = io.ReadFull(conn, skip[:])
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err == nil {
			skip := make([]byte, int(l[0])+2)
			_, err = io.ReadFull(conn, skip)
		}
	default:
		err = fmt.Errorf("unknown atyp %d", rHdr[3])
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

type protoEntry struct {
	name  string
	proxy string
	stats *protoStats
}

func runLoad(parentCtx context.Context, proxiesRaw, target string, connsPerProto int, rateMBps float64, dur time.Duration, upgradeFlag, reportPath string) {
	if proxiesRaw == "" || target == "" {
		fmt.Fprintln(os.Stderr, "-proxies and -target are required")
		os.Exit(2)
	}
	var entries []protoEntry
	for _, item := range strings.Split(proxiesRaw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 {
			fmt.Fprintf(os.Stderr, "invalid proxy spec: %q\n", item)
			os.Exit(2)
		}
		entries = append(entries, protoEntry{
			name:  strings.TrimSpace(parts[0]),
			proxy: strings.TrimSpace(parts[1]),
			stats: &protoStats{},
		})
	}
	totalConns := len(entries) * connsPerProto
	if totalConns <= 0 {
		fmt.Fprintln(os.Stderr, "no connections configured")
		os.Exit(2)
	}

	// 每连接发送速率（字节/秒），16 KiB 分片节流
	const chunkSize = 16 * 1024
	perConnBps := (rateMBps * 1024 * 1024) / float64(totalConns)
	chunkInterval := time.Duration(float64(chunkSize) / perConnBps * float64(time.Second))
	if chunkInterval < 5*time.Millisecond {
		chunkInterval = 5 * time.Millisecond
	}

	payload := make([]byte, chunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}

	ctx, cancel := context.WithTimeout(parentCtx, dur)
	defer cancel()

	// 先建立全部初始连接（确保 60 条长连接全部就绪后开始计时）
	type workerConn struct {
		entry protoEntry
		conn  net.Conn
	}
	initial := make([]workerConn, 0, totalConns)
	for _, ent := range entries {
		for i := 0; i < connsPerProto; i++ {
			var c net.Conn
			var err error
			for attempt := 0; attempt < 10; attempt++ {
				c, err = dialSOCKS5(ctx, ent.proxy, target)
				if err == nil {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "initial dial %s[%d] via %s failed: %v\n", ent.name, i, ent.proxy, err)
				os.Exit(1)
			}
			initial = append(initial, workerConn{entry: ent, conn: c})
		}
	}
	fmt.Printf("lowmem1-loadgen: all %d connections established (%d protos x %d), pacing ~%.2f MB/s uplink (%.2f MB/s bidir), duration=%s\n",
		totalConns, len(entries), connsPerProto, rateMBps, rateMBps*2, dur)

	start := time.Now()
	var wg sync.WaitGroup
	for idx, wc := range initial {
		wg.Add(1)
		go func(id int, ent protoEntry, conn net.Conn) {
			defer wg.Done()
			// 错峰启动，避免所有 60 条连接同一毫秒发包
			jitter := time.Duration(id%connsPerProto) * (chunkInterval / time.Duration(connsPerProto+1))
			if jitter > 0 {
				t := time.NewTimer(jitter)
				select {
				case <-ctx.Done():
					t.Stop()
					if conn != nil {
						_ = conn.Close()
					}
					return
				case <-t.C:
				}
			}

			for {
				if conn == nil {
					if ctx.Err() != nil {
						return
					}
					c, err := dialSOCKS5(ctx, ent.proxy, target)
					if err != nil {
						if ctx.Err() != nil {
							return
						}
						if isUpgrading(upgradeFlag) {
							atomic.AddInt64(&ent.stats.DialErrorsDuringUpgrade, 1)
						} else {
							atomic.AddInt64(&ent.stats.DialErrorsOutsideUpgrade, 1)
						}
						time.Sleep(250 * time.Millisecond)
						continue
					}
					conn = c
				}

				err := runConnLoop(ctx, conn, payload, chunkInterval, ent.stats)
				_ = conn.Close()
				conn = nil
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					if isUpgrading(upgradeFlag) {
						atomic.AddInt64(&ent.stats.DisconnectsDuringUpgrade, 1)
					} else {
						atomic.AddInt64(&ent.stats.DisconnectsOutsideUpgrade, 1)
					}
					time.Sleep(200 * time.Millisecond)
				}
			}
		}(idx, wc.entry, wc.conn)
	}

	wg.Wait()
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}

	rep := report{
		DurationSec: elapsed,
		PerProto:    make(map[string]*protoStats, len(entries)),
	}
	for _, ent := range entries {
		st := &protoStats{
			BytesSent:                 atomic.LoadInt64(&ent.stats.BytesSent),
			BytesRecv:                 atomic.LoadInt64(&ent.stats.BytesRecv),
			DisconnectsOutsideUpgrade: atomic.LoadInt64(&ent.stats.DisconnectsOutsideUpgrade),
			DisconnectsDuringUpgrade:  atomic.LoadInt64(&ent.stats.DisconnectsDuringUpgrade),
			DialErrorsOutsideUpgrade:  atomic.LoadInt64(&ent.stats.DialErrorsOutsideUpgrade),
			DialErrorsDuringUpgrade:   atomic.LoadInt64(&ent.stats.DialErrorsDuringUpgrade),
		}
		rep.PerProto[ent.name] = st
		rep.TotalBytesSent += st.BytesSent
		rep.TotalBytesRecv += st.BytesRecv
		rep.DisconnectsOutsideUpgrade += st.DisconnectsOutsideUpgrade
		rep.DisconnectsDuringUpgrade += st.DisconnectsDuringUpgrade
		rep.DialErrorsOutsideUpgrade += st.DialErrorsOutsideUpgrade
	}
	rep.TotalBytes = rep.TotalBytesSent + rep.TotalBytesRecv
	rep.OneWayMBps = float64(rep.TotalBytesSent) / (1024 * 1024) / elapsed
	rep.ThroughputMBps = float64(rep.TotalBytes) / (1024 * 1024) / elapsed

	data, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(data))
	if reportPath != "" {
		_ = os.WriteFile(reportPath, data, 0o644)
	}
}

func runConnLoop(ctx context.Context, conn net.Conn, payload []byte, interval time.Duration, st *protoStats) error {
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				atomic.AddInt64(&st.BytesRecv, int64(n))
			}
			if err != nil {
				errCh <- err
				return
			}
		}
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			if ctx.Err() != nil {
				return nil
			}
			if err == nil {
				return errors.New("unexpected eof")
			}
			return err
		case <-ticker.C:
			n, err := conn.Write(payload)
			if n > 0 {
				atomic.AddInt64(&st.BytesSent, int64(n))
			}
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
	}
}
