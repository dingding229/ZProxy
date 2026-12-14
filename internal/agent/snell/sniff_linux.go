//go:build linux

package snell

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

const (
	soOriginalDst        = 80 // SO_ORIGINAL_DST (SOL_IP) & IP6T_SO_ORIGINAL_DST (SOL_IPV6)
	ipTransparent        = 19 // IP_TRANSPARENT
	ipRecvOrigDstAddr    = 20 // IP_RECVORIGDSTADDR / IP_ORIGDSTADDR
	ipv6Transparent      = 75 // IPV6_TRANSPARENT
	ipv6RecvOrigDstAddr  = 74 // IPV6_RECVORIGDSTADDR / IPV6_ORIGDSTADDR
	soMarkOpt            = 36 // SO_MARK
	snellSniffDialTimout = 10 * time.Second
)

// ProbeSnellSniffCapabilities 探测本机内核是否满足 Snell TCP 重定向与 UDP TPROXY 前提。
// 若 UDP TPROXY 前提不满足，记一条 Info 日志并返回 (true, false)，自动仅启用 TCP 协议识别。
func ProbeSnellSniffCapabilities(log *slog.Logger) (tcpOK bool, udpOK bool) {
	if _, err := exec.LookPath("nft"); err != nil {
		if log != nil {
			log.Info("snell protocol sniffing disabled: nft binary not found", "err", err)
		}
		return false, false
	}
	tcpOK = true

	// 1. 校验 IP_TRANSPARENT 与 IP_RECVORIGDSTADDR 套接字选项
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing", "reason", "socket: "+err.Error())
		}
		return tcpOK, false
	}
	errTrans := syscall.SetsockoptInt(fd, syscall.SOL_IP, ipTransparent, 1)
	errOrig := syscall.SetsockoptInt(fd, syscall.SOL_IP, ipRecvOrigDstAddr, 1)
	_ = syscall.Close(fd)
	if errTrans != nil || errOrig != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing",
				"reason", fmt.Sprintf("setsockopt transparent=%v recvorigdst=%v", errTrans, errOrig))
		}
		return tcpOK, false
	}

	// 2. 校验 ip 命令与策略路由权限
	if _, err := exec.LookPath("ip"); err != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing", "reason", "ip binary not found")
		}
		return tcpOK, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "ip", "-4", "rule", "show").CombinedOutput(); err != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing",
				"reason", fmt.Sprintf("ip rule show failed: %v (%s)", err, strings.TrimSpace(string(out))))
		}
		return tcpOK, false
	}

	// 3. 使用 nft -c（dry-run，不修改现网规则）校验内核 nft_tproxy 模块可用性
	probeScript := fmt.Sprintf(`table inet zproxy_tproxy_probe {
  chain p {
    type filter hook prerouting priority mangle; policy accept;
    meta mark 0x%08x ip protocol udp tproxy ip to 127.0.0.1:12345 accept
  }
}
`, snellSniffTProxyMark)
	cmd := exec.CommandContext(ctx, "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(probeScript)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing",
				"reason", fmt.Sprintf("nft tproxy unsupported: %v (%s)", err, strings.TrimSpace(stderr.String())))
		}
		return tcpOK, false
	}

	return tcpOK, true
}

func setBypassMarkControl(_, _ string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMarkOpt, snellSniffBypassMark)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func getOriginalDst(conn *net.TCPConn) (netip.AddrPort, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("syscall conn: %w", err)
	}
	isV6 := false
	if la, ok := conn.LocalAddr().(*net.TCPAddr); ok && la != nil {
		if addr, ok := netip.AddrFromSlice(la.IP); ok && addr.Is6() && !addr.Is4In6() {
			isV6 = true
		}
	}

	var out netip.AddrPort
	var callErr error
	err = rawConn.Control(func(fd uintptr) {
		if isV6 {
			var buf [28]byte
			slen := uint32(len(buf))
			_, _, errno := syscall.Syscall6(
				syscall.SYS_GETSOCKOPT,
				fd,
				uintptr(syscall.SOL_IPV6),
				uintptr(soOriginalDst),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(unsafe.Pointer(&slen)),
				0,
			)
			if errno != 0 {
				callErr = errno
				return
			}
			out, callErr = parseOriginalDstV6(buf[:slen])
			return
		}
		var buf [16]byte
		slen := uint32(len(buf))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&slen)),
			0,
		)
		if errno != 0 {
			callErr = errno
			return
		}
		out, callErr = parseOriginalDstV4(buf[:slen])
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	if callErr != nil {
		return netip.AddrPort{}, callErr
	}
	return out, nil
}

// lookupLocalSocketUID 从 /proc/net/{tcp,tcp6,udp,udp6} 查找指定本机源端口对应的 Snell 审计 UID。
func lookupLocalSocketUID(network string, srcPort uint16) (uint32, bool) {
	if srcPort == 0 {
		return 0, false
	}
	var files []string
	if network == "udp" {
		files = []string{"/proc/net/udp", "/proc/net/udp6"}
	} else {
		files = []string{"/proc/net/tcp", "/proc/net/tcp6"}
	}
	wantHex := fmt.Sprintf(":%04X", srcPort)
	for _, path := range files {
		if uid, ok := findUIDInProcNet(path, wantHex); ok {
			return uid, true
		}
	}
	return 0, false
}

func findUIDInProcNet(path, wantPortSuffix string) (uint32, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, false
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		if !strings.HasSuffix(fields[1], wantPortSuffix) {
			continue
		}
		uid64, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			continue
		}
		uid := uint32(uid64)
		if uid > AuditBaseUID {
			return uid, true
		}
	}
	return 0, false
}

func ensureSniffTProxyRoutes(ctx context.Context, hasV6 bool, log *slog.Logger) error {
	markSpec := fmt.Sprintf("0x%08x", snellSniffTProxyMark)
	tblSpec := strconv.Itoa(snellSniffTProxyTable)

	// 先幂等检查 ip -4 rule 是否已存在
	out, err := exec.CommandContext(ctx, "ip", "-4", "rule", "show").CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip -4 rule show: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), fmt.Sprintf("fwmark %s lookup %s", markSpec, tblSpec)) &&
		!strings.Contains(string(out), fmt.Sprintf("fwmark 0x%x lookup %s", snellSniffTProxyMark, tblSpec)) {
		if addOut, err := exec.CommandContext(ctx, "ip", "-4", "rule", "add", "fwmark", markSpec, "lookup", tblSpec).CombinedOutput(); err != nil {
			return fmt.Errorf("ip -4 rule add: %w (%s)", err, strings.TrimSpace(string(addOut)))
		}
	}
	if routeOut, err := exec.CommandContext(ctx, "ip", "-4", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", tblSpec).CombinedOutput(); err != nil {
		return fmt.Errorf("ip -4 route replace: %w (%s)", err, strings.TrimSpace(string(routeOut)))
	}

	if hasV6 {
		out6, err6 := exec.CommandContext(ctx, "ip", "-6", "rule", "show").CombinedOutput()
		if err6 == nil {
			if !strings.Contains(string(out6), fmt.Sprintf("fwmark %s lookup %s", markSpec, tblSpec)) &&
				!strings.Contains(string(out6), fmt.Sprintf("fwmark 0x%x lookup %s", snellSniffTProxyMark, tblSpec)) {
				_ = exec.CommandContext(ctx, "ip", "-6", "rule", "add", "fwmark", markSpec, "lookup", tblSpec).Run()
			}
			_ = exec.CommandContext(ctx, "ip", "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", tblSpec).Run()
		} else if log != nil {
			log.Debug("snell udp tproxy ipv6 rule unavailable", "err", err6)
		}
	}
	return nil
}

func cleanupSniffTProxyRoutes(ctx context.Context) {
	markSpec := fmt.Sprintf("0x%08x", snellSniffTProxyMark)
	tblSpec := strconv.Itoa(snellSniffTProxyTable)
	for range 4 {
		if err := exec.CommandContext(ctx, "ip", "-4", "rule", "del", "fwmark", markSpec, "lookup", tblSpec).Run(); err != nil {
			break
		}
	}
	_ = exec.CommandContext(ctx, "ip", "-4", "route", "flush", "table", tblSpec).Run()
	for range 4 {
		if err := exec.CommandContext(ctx, "ip", "-6", "rule", "del", "fwmark", markSpec, "lookup", tblSpec).Run(); err != nil {
			break
		}
	}
	_ = exec.CommandContext(ctx, "ip", "-6", "route", "flush", "table", tblSpec).Run()
}

func listenUDPTProxy(network, addr string, isV6 bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if isV6 {
					_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, syscall.IPV6_V6ONLY, 1)
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1); err != nil {
						sockErr = err
						return
					}
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6RecvOrigDstAddr, 1); err != nil {
						sockErr = err
						return
					}
				} else {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1); err != nil {
						sockErr = err
						return
					}
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipRecvOrigDstAddr, 1); err != nil {
						sockErr = err
						return
					}
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("not a UDPConn")
	}
	return uc, nil
}

func listenTransparentReplyUDP(origDst netip.AddrPort) (*net.UDPConn, error) {
	isV6 := origDst.Addr().Is6() && !origDst.Addr().Is4In6()
	network := "udp4"
	if isV6 {
		network = "udp6"
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMarkOpt, snellSniffBypassMark); err != nil {
					sockErr = err
					return
				}
				if isV6 {
					_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, syscall.IPV6_V6ONLY, 1)
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1); err != nil {
						sockErr = err
						return
					}
				} else {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparent, 1); err != nil {
						sockErr = err
						return
					}
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, origDst.String())
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("not a UDPConn")
	}
	return uc, nil
}

func dialUpstreamUDPWithMark(origDst netip.AddrPort) (*net.UDPConn, error) {
	network := "udp4"
	if origDst.Addr().Is6() && !origDst.Addr().Is4In6() {
		network = "udp6"
	}
	d := net.Dialer{
		Timeout: snellSniffDialTimout,
		Control: setBypassMarkControl,
	}
	c, err := d.Dial(network, origDst.String())
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UDPConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("not a UDPConn")
	}
	return uc, nil
}

func parseUDPOrigDstOOB(oob []byte) (netip.AddrPort, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse cmsg: %w", err)
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_IP && m.Header.Type == ipRecvOrigDstAddr {
			return parseOriginalDstV4(m.Data)
		}
		if m.Header.Level == syscall.SOL_IPV6 && m.Header.Type == ipv6RecvOrigDstAddr {
			return parseOriginalDstV6(m.Data)
		}
	}
	return netip.AddrPort{}, errors.New("missing IP_ORIGDSTADDR control message")
}

// snellSniffer 承接 Snell 审计用户的 TCP REDIRECT 与 UDP TPROXY 透明协议嗅探和转发。
type snellSniffer struct {
	ctrl   *AuditController
	log    *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	tcpLn     *net.TCPListener
	tcpPort   int
	udpV4     *net.UDPConn
	udpV4Port int
	udpV6     *net.UDPConn
	udpV6Port int
	udpRoutes bool

	udpSessions *snellUDPSessionTable
}

func startSnellSniffer(ctrl *AuditController, enableUDP bool, log *slog.Logger) (*snellSniffer, error) {
	if log == nil {
		log = slog.Default()
	}
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{Port: 0})
	if err != nil {
		return nil, fmt.Errorf("snell sniffer tcp listen: %w", err)
	}
	tcpPort := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithCancel(context.Background())
	s := &snellSniffer{
		ctrl:    ctrl,
		log:     log.With("component", "snell-sniff"),
		ctx:     ctx,
		cancel:  cancel,
		tcpLn:   ln,
		tcpPort: tcpPort,
	}

	if enableUDP {
		uv4, err := listenUDPTProxy("udp4", "0.0.0.0:0", false)
		if err != nil {
			s.log.Info("snell udp tproxy ipv4 listen failed; continuing with tcp-only", "err", err)
		} else {
			s.udpV4 = uv4
			s.udpV4Port = uv4.LocalAddr().(*net.UDPAddr).Port
			uv6, err6 := listenUDPTProxy("udp6", "[::]:0", true)
			if err6 == nil {
				s.udpV6 = uv6
				s.udpV6Port = uv6.LocalAddr().(*net.UDPAddr).Port
			}
			rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
			rErr := ensureSniffTProxyRoutes(rCtx, s.udpV6 != nil, s.log)
			rCancel()
			if rErr != nil {
				s.log.Info("snell udp tproxy policy route setup failed; continuing with tcp-only", "err", rErr)
				_ = s.udpV4.Close()
				s.udpV4 = nil
				s.udpV4Port = 0
				if s.udpV6 != nil {
					_ = s.udpV6.Close()
					s.udpV6 = nil
					s.udpV6Port = 0
				}
			} else {
				s.udpRoutes = true
				s.udpSessions = newSnellUDPSessionTable(snellSniffUDPMaxSessions, snellSniffUDPIdleTimeout, s.logUDPSessionComplete)
			}
		}
	}

	s.wg.Add(1)
	go s.acceptTCPLoop()

	if s.udpV4 != nil {
		s.wg.Add(1)
		go s.readUDPLoop(s.udpV4)
	}
	if s.udpV6 != nil {
		s.wg.Add(1)
		go s.readUDPLoop(s.udpV6)
	}
	if s.udpSessions != nil {
		s.wg.Add(1)
		go s.reapUDPLoop()
	}

	s.log.Info("snell transparent sniffer started",
		"tcp_port", s.tcpPort,
		"udp_v4_port", s.udpV4Port,
		"udp_v6_port", s.udpV6Port,
	)
	return s, nil
}

func (s *snellSniffer) Ports() auditNFTSniffConfig {
	if s == nil {
		return auditNFTSniffConfig{}
	}
	return auditNFTSniffConfig{
		TCPPort:   s.tcpPort,
		UDPV4Port: s.udpV4Port,
		UDPV6Port: s.udpV6Port,
	}
}

func (s *snellSniffer) Close(ctx context.Context) {
	if s == nil {
		return
	}
	s.cancel()
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	if s.udpV4 != nil {
		_ = s.udpV4.Close()
	}
	if s.udpV6 != nil {
		_ = s.udpV6.Close()
	}
	if s.udpSessions != nil {
		s.udpSessions.CloseAll()
	}
	s.wg.Wait()
	if s.udpRoutes {
		cleanupSniffTProxyRoutes(ctx)
	}
}

func (s *snellSniffer) acceptTCPLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.AcceptTCP()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleTCPConn(conn)
	}
}

func (s *snellSniffer) handleTCPConn(conn *net.TCPConn) {
	defer conn.Close()
	startTime := time.Now()

	origDst, err := getOriginalDst(conn)
	if err != nil {
		s.log.Debug("snell sniff tcp getOriginalDst failed", "err", err)
		return
	}
	if isSnellAntiLoopDest(origDst, uint16(s.tcpPort), uint16(s.udpV4Port)) {
		s.log.Debug("snell sniff tcp anti-loop dropped", "dst", origDst.String())
		return
	}

	var srcPort uint16
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ra != nil {
		srcPort = uint16(ra.Port)
	}
	binding, ok := s.resolveBinding("tcp", srcPort)
	if !ok {
		s.log.Debug("snell sniff tcp unable to map socket to audit user", "src_port", srcPort, "dst", origDst.String())
		return
	}

	cachedDomain := s.ctrl.dnsCache.Lookup(binding.Slot.Slot, origDst.Addr().Unmap().String())
	ar := s.ctrl.accessRules.Load()

	var prefix []byte
	var sniffedProto, sniffedDomain string
	if !isSnellServerFirstPort(origDst.Port()) {
		var perr error
		prefix, sniffedProto, sniffedDomain, perr = router.PeekAndSniffTCPWithErr(conn, snellSniffTCPTimeout)
		if perr != nil {
			return
		}
	}

	dec := evalSnellSniffRules(ar, binding.UserID, origDst, cachedDomain, sniffedProto, sniffedDomain)
	if dec.Hit {
		s.ctrl.emitHit(wire.AccessRuleHit{
			RuleID:      dec.Rule.ID,
			RuleName:    dec.Rule.Name,
			UserID:      binding.UserID,
			Inbound:     binding.Tag,
			Destination: dec.DestText,
			DestIP:      dec.DestIP,
			Action:      dec.Rule.Action,
			Time:        startTime.Unix(),
		})
	}
	if dec.Blocked {
		s.logAccessRecord(accesslog.Record{
			Time:        startTime.Format(time.RFC3339),
			Inbound:     binding.Tag,
			UserID:      binding.UserID,
			Destination: dec.DestText,
			DestIP:      dec.DestIP,
			Network:     "tcp",
			RuleID:      dec.Rule.ID,
			Action:      wire.AccessRuleActionBlock,
			Protocol:    dec.Protocol,
		})
		return
	}

	dialer := net.Dialer{
		Timeout: snellSniffDialTimout,
		Control: setBypassMarkControl,
	}
	rawUp, err := dialer.DialContext(s.ctx, "tcp", origDst.String())
	if err != nil {
		return
	}
	upConn, ok := rawUp.(*net.TCPConn)
	if !ok {
		_ = rawUp.Close()
		return
	}
	defer upConn.Close()

	var upBytes, downBytes int64
	if len(prefix) > 0 {
		n, werr := upConn.Write(prefix)
		upBytes += int64(n)
		if werr != nil {
			return
		}
	}

	// 直接对原始 *net.TCPConn 双向 io.Copy，保留 Linux splice(2) 零拷贝路径。
	var relayWG sync.WaitGroup
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		n, _ := io.Copy(conn, upConn)
		downBytes = n
		_ = conn.CloseWrite()
	}()
	nUp, _ := io.Copy(upConn, conn)
	upBytes += nUp
	_ = upConn.CloseWrite()
	relayWG.Wait()

	var ruleID int64
	var ruleAction string
	if dec.Hit {
		ruleID = dec.Rule.ID
		ruleAction = dec.Rule.Action
	}
	s.logAccessRecord(accesslog.Record{
		Time:        startTime.Format(time.RFC3339),
		Inbound:     binding.Tag,
		UserID:      binding.UserID,
		Destination: dec.DestText,
		DestIP:      dec.DestIP,
		Network:     "tcp",
		Up:          uint64(max(0, upBytes)),
		Down:        uint64(max(0, downBytes)),
		DurationMs:  time.Since(startTime).Milliseconds(),
		RuleID:      ruleID,
		Action:      ruleAction,
		Protocol:    dec.Protocol,
	})
}

func (s *snellSniffer) readUDPLoop(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	for {
		n, oobn, _, srcAddr, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		origDst, err := parseUDPOrigDstOOB(oob[:oobn])
		if err != nil {
			continue
		}
		if isSnellAntiLoopDest(origDst, uint16(s.tcpPort), uint16(s.udpV4Port)) {
			continue
		}
		s.handleUDPPacket(srcAddr, origDst, buf[:n])
	}
}

func (s *snellSniffer) handleUDPPacket(srcAddr, origDst netip.AddrPort, payload []byte) {
	now := time.Now()
	key := snellUDPKey{Src: srcAddr, Dst: origDst}

	if sess, ok := s.udpSessions.Get(key, now); ok {
		if sess.blocked {
			return
		}
		if sess.upstream != nil {
			if n, err := sess.upstream.Write(payload); err == nil && n > 0 {
				sess.upBytes.Add(uint64(n))
			}
		}
		return
	}

	binding, ok := s.resolveBinding("udp", srcAddr.Port())
	if !ok {
		return
	}

	cachedDomain := s.ctrl.dnsCache.Lookup(binding.Slot.Slot, origDst.Addr().Unmap().String())
	ar := s.ctrl.accessRules.Load()
	proto, domain := router.SniffUDPPayload(payload)
	dec := evalSnellSniffRules(ar, binding.UserID, origDst, cachedDomain, proto, domain)

	if dec.Hit {
		s.ctrl.emitHit(wire.AccessRuleHit{
			RuleID:      dec.Rule.ID,
			RuleName:    dec.Rule.Name,
			UserID:      binding.UserID,
			Inbound:     binding.Tag,
			Destination: dec.DestText,
			DestIP:      dec.DestIP,
			Action:      dec.Rule.Action,
			Time:        now.Unix(),
		})
	}
	if dec.Blocked {
		blockedSess := &snellUDPSession{
			key:        key,
			blocked:    true,
			blockUntil: now.Add(snellSniffUDPBlockedTTL).UnixNano(),
		}
		s.udpSessions.Put(key, blockedSess, now)
		s.logAccessRecord(accesslog.Record{
			Time:        now.Format(time.RFC3339),
			Inbound:     binding.Tag,
			UserID:      binding.UserID,
			Destination: dec.DestText,
			DestIP:      dec.DestIP,
			Network:     "udp",
			RuleID:      dec.Rule.ID,
			Action:      wire.AccessRuleActionBlock,
			Protocol:    dec.Protocol,
		})
		return
	}

	upstream, err := dialUpstreamUDPWithMark(origDst)
	if err != nil {
		return
	}
	replyConn, err := listenTransparentReplyUDP(origDst)
	if err != nil {
		_ = upstream.Close()
		return
	}

	var ruleID int64
	var ruleAction string
	if dec.Hit {
		ruleID = dec.Rule.ID
		ruleAction = dec.Rule.Action
	}
	sess := &snellUDPSession{
		key:        key,
		startTime:  now,
		binding:    binding,
		destText:   dec.DestText,
		destIP:     dec.DestIP,
		proto:      dec.Protocol,
		ruleID:     ruleID,
		ruleAction: ruleAction,
		upstream:   upstream,
		replyConn:  replyConn,
	}
	actual, inserted := s.udpSessions.Put(key, sess, now)
	if !inserted {
		sess.Close()
		if actual.blocked {
			return
		}
		if actual.upstream != nil {
			if n, err := actual.upstream.Write(payload); err == nil && n > 0 {
				actual.upBytes.Add(uint64(n))
			}
		}
		return
	}

	if n, err := upstream.Write(payload); err == nil && n > 0 {
		sess.upBytes.Add(uint64(n))
	}

	s.wg.Add(1)
	go s.pumpUDPReply(sess)
}

func (s *snellSniffer) pumpUDPReply(sess *snellUDPSession) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, err := sess.upstream.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		sess.touch(time.Now())
		sess.downBytes.Add(uint64(n))
		_, _ = sess.replyConn.WriteToUDPAddrPort(buf[:n], sess.key.Src)
	}
}

func (s *snellSniffer) reapUDPLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.udpSessions.ReapExpired(now)
		}
	}
}

func (s *snellSniffer) logUDPSessionComplete(sess *snellUDPSession) {
	if sess == nil || sess.blocked {
		return
	}
	s.logAccessRecord(accesslog.Record{
		Time:        sess.startTime.Format(time.RFC3339),
		Inbound:     sess.binding.Tag,
		UserID:      sess.binding.UserID,
		Destination: sess.destText,
		DestIP:      sess.destIP,
		Network:     "udp",
		Up:          sess.upBytes.Load(),
		Down:        sess.downBytes.Load(),
		DurationMs:  time.Since(sess.startTime).Milliseconds(),
		RuleID:      sess.ruleID,
		Action:      sess.ruleAction,
		Protocol:    sess.proto,
	})
}

func (s *snellSniffer) resolveBinding(network string, srcPort uint16) (auditUserBinding, bool) {
	if uid, ok := lookupLocalSocketUID(network, srcPort); ok {
		if b, found := s.ctrl.bindingByUID(uid); found {
			return b, true
		}
	}
	// 兜底：若并发短连接在 /proc 扫描前已进入 TIME_WAIT/关闭，且当前仅有一名启用协议嗅探的用户，则安全归属该用户
	return s.ctrl.singleSniffBinding()
}

func (s *snellSniffer) logAccessRecord(rec accesslog.Record) {
	s.ctrl.mu.Lock()
	al := s.ctrl.accessLog
	s.ctrl.mu.Unlock()
	if al != nil {
		al.LogRecord(rec)
	}
}
