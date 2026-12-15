//go:build linux

package snell

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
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
	"sync/atomic"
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

	// 2. 校验 ip 命令与策略路由权限（同时检查表/标记冲突，NS01）
	if _, err := exec.LookPath("ip"); err != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing", "reason", "ip binary not found")
		}
		return tcpOK, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "-4", "rule", "show").CombinedOutput()
	if err != nil {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing",
				"reason", fmt.Sprintf("ip rule show failed: %v (%s)", err, strings.TrimSpace(string(out))))
		}
		return tcpOK, false
	}
	if _, conflict := inspectTProxyRulesOutput(string(out)); conflict != "" {
		if log != nil {
			log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing", "reason", conflict)
		}
		return tcpOK, false
	}
	routeOut, rErr := exec.CommandContext(ctx, "ip", "-4", "route", "show", "table", strconv.Itoa(snellSniffTProxyTable)).CombinedOutput()
	if rErr != nil {
		if !isIPTableEmptyErr(string(routeOut)) {
			if log != nil {
				log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing",
					"reason", fmt.Sprintf("ip route show table %d failed: %v (%s)", snellSniffTProxyTable, rErr, strings.TrimSpace(string(routeOut))))
			}
			return tcpOK, false
		}
	} else {
		if _, conflict := inspectTProxyRoutesOutput(string(routeOut), false); conflict != "" {
			if log != nil {
				log.Info("snell udp tproxy unavailable; falling back to tcp-only sniffing", "reason", conflict)
			}
			return tcpOK, false
		}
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

// formatProcNetAddrV4 将 IPv4 地址编码为 /proc/net/{tcp,udp} 的小端 8 位十六进制。
func formatProcNetAddrV4(ip netip.Addr) string {
	b := ip.As4()
	// /proc/net/tcp & udp on little-endian x86_64/arm64 store IPv4 as host-order u32.
	v := binary.NativeEndian.Uint32(b[:])
	return fmt.Sprintf("%08X", v)
}

// formatProcNetAddrV6 将 IPv6 地址编码为 /proc/net/{tcp6,udp6} 的 4 个小端 32 位十六进制。
func formatProcNetAddrV6(ip netip.Addr) string {
	b := ip.As16()
	w0 := binary.NativeEndian.Uint32(b[0:4])
	w1 := binary.NativeEndian.Uint32(b[4:8])
	w2 := binary.NativeEndian.Uint32(b[8:12])
	w3 := binary.NativeEndian.Uint32(b[12:16])
	return fmt.Sprintf("%08X%08X%08X%08X", w0, w1, w2, w3)
}

// lookupLocalSocketUID 从 /proc/net/{tcp,tcp6,udp,udp6} 精确反查套接字归属的 Snell 审计 UID（NS02）。
// - TCP：精确匹配四元组 (local_ip:local_port, origDst_ip:origDst_port)；
// - UDP：精确匹配 (local_port) 且 local_ip 为 srcIP 或通配地址（0.0.0.0 / ::）；
// - 若同时匹配到多个不同的审计 UID，标记 ambiguous=true，拒绝猜测归属。
func lookupLocalSocketUID(network string, srcAddr, origDst netip.AddrPort) (uid uint32, ambiguous bool, ok bool) {
	if !srcAddr.IsValid() || srcAddr.Port() == 0 {
		return 0, false, false
	}
	srcIP := srcAddr.Addr().Unmap()
	portHex := fmt.Sprintf("%04X", srcAddr.Port())

	if network == "tcp" {
		dstIP := origDst.Addr().Unmap()
		dstPortHex := fmt.Sprintf("%04X", origDst.Port())
		if srcIP.Is4() {
			localExact := formatProcNetAddrV4(srcIP) + ":" + portHex
			remExact := ""
			if dstIP.Is4() && origDst.Port() > 0 {
				remExact = formatProcNetAddrV4(dstIP) + ":" + dstPortHex
			}
			if u, amb, found := findUIDInProcNetTCP("/proc/net/tcp", localExact, remExact); found || amb {
				return u, amb, found
			}
			// 双栈套接字可能以 IPv4-mapped IPv6 形式出现在 /proc/net/tcp6
			localV6 := formatProcNetAddrV6(netip.AddrFrom16(srcIP.As16())) + ":" + portHex
			remV6 := ""
			if dstIP.Is4() && origDst.Port() > 0 {
				remV6 = formatProcNetAddrV6(netip.AddrFrom16(dstIP.As16())) + ":" + dstPortHex
			}
			return findUIDInProcNetTCP("/proc/net/tcp6", localV6, remV6)
		}
		localV6 := formatProcNetAddrV6(srcIP) + ":" + portHex
		remV6 := ""
		if dstIP.Is6() && origDst.Port() > 0 {
			remV6 = formatProcNetAddrV6(dstIP) + ":" + dstPortHex
		}
		return findUIDInProcNetTCP("/proc/net/tcp6", localV6, remV6)
	}

	// UDP：检查对应地址族及双栈通配绑定
	if srcIP.Is4() {
		srcHex4 := formatProcNetAddrV4(srcIP)
		anyHex4 := "00000000"
		u4, amb4, ok4 := findUIDInProcNetUDP("/proc/net/udp", portHex, srcHex4, anyHex4)
		if amb4 {
			return 0, true, false
		}
		srcHex6 := formatProcNetAddrV6(netip.AddrFrom16(srcIP.As16()))
		anyHex6 := "00000000000000000000000000000000"
		u6, amb6, ok6 := findUIDInProcNetUDP("/proc/net/udp6", portHex, srcHex6, anyHex6)
		if amb6 {
			return 0, true, false
		}
		if ok4 && ok6 && u4 != u6 {
			return 0, true, false
		}
		if ok4 {
			return u4, false, true
		}
		return u6, false, ok6
	}
	srcHex6 := formatProcNetAddrV6(srcIP)
	anyHex6 := "00000000000000000000000000000000"
	return findUIDInProcNetUDP("/proc/net/udp6", portHex, srcHex6, anyHex6)
}

func findUIDInProcNetTCP(path, wantLocal, wantRemote string) (uint32, bool, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, false, false
	}
	var matchedUID uint32
	found := false
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		if fields[1] != wantLocal {
			continue
		}
		if wantRemote != "" && fields[2] != wantRemote {
			continue
		}
		uid64, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			continue
		}
		uid := uint32(uid64)
		if uid <= AuditBaseUID {
			continue
		}
		if found && matchedUID != uid {
			return 0, true, false
		}
		matchedUID = uid
		found = true
	}
	return matchedUID, false, found
}

func findUIDInProcNetUDP(path, portHex, srcIPHex, anyIPHex string) (uint32, bool, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, false, false
	}
	wantExact := srcIPHex + ":" + portHex
	wantAny := anyIPHex + ":" + portHex

	var exactUID uint32
	exactFound := false
	var anyUID uint32
	anyFound := false

	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		local := fields[1]
		if local != wantExact && local != wantAny {
			continue
		}
		uid64, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			continue
		}
		uid := uint32(uid64)
		if uid <= AuditBaseUID {
			continue
		}
		if local == wantExact {
			if exactFound && exactUID != uid {
				return 0, true, false
			}
			exactUID = uid
			exactFound = true
		} else {
			if anyFound && anyUID != uid {
				return 0, true, false
			}
			anyUID = uid
			anyFound = true
		}
	}
	if exactFound {
		return exactUID, false, true
	}
	return anyUID, false, anyFound
}

// ---------- 策略路由按地址族三阶段管理与精确所有权清理（NS01 / N03 / NT01） ----------

// 可注入命令执行器，便于单测验证策略路由冲突、部分失败回滚与精确删除。
var runIPCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "ip", args...).CombinedOutput()
}

func ipFamilyFlag(isV6 bool) string {
	if isV6 {
		return "-6"
	}
	return "-4"
}

func tproxyLocalPrefix(isV6 bool) string {
	if isV6 {
		return "::/0"
	}
	return "0.0.0.0/0"
}

func isIPTableEmptyErr(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "fib table does not exist") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "no such file or directory")
}

func isIPNotFoundErr(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "no such process") ||
		strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "not found") ||
		strings.Contains(low, "enoent")
}

// ensureFamilyTProxyRoute 按地址族执行三阶段策略路由配置（CS01 / C01 / N03）：
// - 仅认本实例实际创建或 prevOwned（来自持久化所有权标记）精确记录的资源；
// - 预存但无标记的匹配规则/路由一律视为冲突，不声明所有权、不覆盖、保守降级；
// - 读取路由表失败（非表不存在）时保守降级；
// - route 添加失败时使用独立 context 回滚刚添加的 rule，若回滚失败返回部分所有权供持久化重试。
func ensureFamilyTProxyRoute(ctx context.Context, isV6 bool, prevOwned tproxyFamilyOwnership) (tproxyFamilyOwnership, error) {
	fam := ipFamilyFlag(isV6)
	markSpec := fmt.Sprintf("0x%08x", snellSniffTProxyMark)
	tblSpec := strconv.Itoa(snellSniffTProxyTable)
	prefSpec := strconv.Itoa(snellSniffTProxyPriority)
	prefix := tproxyLocalPrefix(isV6)

	// 1. 检查规则冲突（CS01）
	ruleOut, err := runIPCmdFn(ctx, fam, "rule", "show")
	if err != nil {
		return tproxyFamilyOwnership{}, fmt.Errorf("ip %s rule show: %w (%s)", fam, err, strings.TrimSpace(string(ruleOut)))
	}
	ruleExists, ruleConflict := inspectTProxyRulesOutput(string(ruleOut))
	if ruleConflict != "" {
		return tproxyFamilyOwnership{}, fmt.Errorf("tproxy %s policy rule conflict: %s", fam, ruleConflict)
	}
	if ruleExists && !prevOwned.RuleOwned {
		return tproxyFamilyOwnership{}, fmt.Errorf("tproxy %s policy rule pre-exists without ownership marker; refusing to claim", fam)
	}

	// 2. 检查路由表冲突（CS01：读取失败非「表不存在」时保守降级）
	routeOut, rErr := runIPCmdFn(ctx, fam, "route", "show", "table", tblSpec)
	routeExists := false
	if rErr != nil {
		if !isIPTableEmptyErr(string(routeOut)) {
			return tproxyFamilyOwnership{}, fmt.Errorf("ip %s route show table %s: %w (%s)", fam, tblSpec, rErr, strings.TrimSpace(string(routeOut)))
		}
	} else {
		var routeConflict string
		routeExists, routeConflict = inspectTProxyRoutesOutput(string(routeOut), isV6)
		if routeConflict != "" {
			return tproxyFamilyOwnership{}, fmt.Errorf("tproxy %s policy route conflict: %s", fam, routeConflict)
		}
		if routeExists && !prevOwned.RouteOwned {
			return tproxyFamilyOwnership{}, fmt.Errorf("tproxy %s policy route pre-exists without ownership marker; refusing to claim", fam)
		}
	}

	var own tproxyFamilyOwnership
	addedRule := false
	if !ruleExists {
		if out, err := runIPCmdFn(ctx, fam, "rule", "add", "pref", prefSpec, "fwmark", markSpec, "lookup", tblSpec); err != nil {
			return tproxyFamilyOwnership{}, fmt.Errorf("ip %s rule add: %w (%s)", fam, err, strings.TrimSpace(string(out)))
		}
		addedRule = true
		own.RuleOwned = true
	} else {
		own.RuleOwned = prevOwned.RuleOwned
	}

	if !routeExists {
		if out, err := runIPCmdFn(ctx, fam, "route", "add", "local", prefix, "dev", "lo", "table", tblSpec); err != nil {
			// N03：使用独立未过期 context 回滚刚添加的 rule，并检查回滚错误
			if addedRule {
				rbCtx, rbCancel := context.WithTimeout(context.Background(), 3*time.Second)
				rbOut, rbErr := runIPCmdFn(rbCtx, fam, "rule", "del", "pref", prefSpec, "fwmark", markSpec, "lookup", tblSpec)
				rbCancel()
				if rbErr != nil && !isIPNotFoundErr(string(rbOut)) {
					return tproxyFamilyOwnership{RuleOwned: true}, fmt.Errorf("ip %s route add: %w (%s); rollback rule del failed: %v (%s)",
						fam, err, strings.TrimSpace(string(out)), rbErr, strings.TrimSpace(string(rbOut)))
				}
			}
			return tproxyFamilyOwnership{}, fmt.Errorf("ip %s route add: %w (%s)", fam, err, strings.TrimSpace(string(out)))
		}
		own.RouteOwned = true
	} else {
		own.RouteOwned = prevOwned.RouteOwned
	}
	return own, nil
}

// cleanupFamilyTProxyRoute 仅删除由本项目拥有的精确规则与精确路由，绝不执行 route flush table（CS01/C01）。
// 返回尚未成功清理的剩余所有权与错误，调用方据此保留标记以便后续重试。
func cleanupFamilyTProxyRoute(ctx context.Context, isV6 bool, own tproxyFamilyOwnership) (tproxyFamilyOwnership, error) {
	if !own.Any() {
		return tproxyFamilyOwnership{}, nil
	}
	fam := ipFamilyFlag(isV6)
	markSpec := fmt.Sprintf("0x%08x", snellSniffTProxyMark)
	tblSpec := strconv.Itoa(snellSniffTProxyTable)
	prefSpec := strconv.Itoa(snellSniffTProxyPriority)
	prefix := tproxyLocalPrefix(isV6)

	rem := own
	var errs []string
	if own.RouteOwned {
		out, err := runIPCmdFn(ctx, fam, "route", "del", "local", prefix, "dev", "lo", "table", tblSpec)
		if err == nil || isIPNotFoundErr(string(out)) {
			rem.RouteOwned = false
		} else {
			errs = append(errs, fmt.Sprintf("ip %s route del: %v (%s)", fam, err, strings.TrimSpace(string(out))))
		}
	}
	if own.RuleOwned {
		out, err := runIPCmdFn(ctx, fam, "rule", "del", "pref", prefSpec, "fwmark", markSpec, "lookup", tblSpec)
		if err == nil || isIPNotFoundErr(string(out)) {
			rem.RuleOwned = false
		} else {
			errs = append(errs, fmt.Sprintf("ip %s rule del: %v (%s)", fam, err, strings.TrimSpace(string(out))))
		}
	}
	if len(errs) > 0 {
		return rem, errors.New(strings.Join(errs, "; "))
	}
	return rem, nil
}

// cleanupOwnedTProxyRoutes 精确清理策略路由（C01）：仅当全部清理成功时才删除标记文件；
// 若部分失败，保留剩余所有权标记供下次重试。
func cleanupOwnedTProxyRoutes(ctx context.Context, st tproxyRouteState, dataDir string) (tproxyRouteState, error) {
	var rem tproxyRouteState
	var errs []string
	if st.V4.Any() {
		r4, err4 := cleanupFamilyTProxyRoute(ctx, false, st.V4)
		rem.V4 = r4
		if err4 != nil {
			errs = append(errs, err4.Error())
		}
	}
	if st.V6.Any() {
		r6, err6 := cleanupFamilyTProxyRoute(ctx, true, st.V6)
		rem.V6 = r6
		if err6 != nil {
			errs = append(errs, err6.Error())
		}
	}
	if rem.Any() {
		_ = saveTProxyOwnedMarker(dataDir, rem)
		return rem, errors.New(strings.Join(errs, "; "))
	}
	if err := removeTProxyOwnedMarker(dataDir); err != nil {
		return rem, err
	}
	return rem, nil
}

// CleanupOwnedTProxyRoutesFromMarker 供 Agent 卸载子命令复用 Go 精确所有权解析与清理逻辑（D02）：
// 逐地址族、逐资源校验标记文件，仅删除可证明属于本项目的项；部分失败时保留剩余标记并返回错误。
func CleanupOwnedTProxyRoutesFromMarker(ctx context.Context, dataDir string, log *slog.Logger) error {
	st, ok := loadTProxyOwnedMarker(dataDir)
	if !ok || !st.Any() {
		return nil
	}
	rem, err := cleanupOwnedTProxyRoutes(ctx, st, dataDir)
	if err != nil {
		if log != nil {
			log.Warn("cleanup owned snell tproxy routes incomplete; remaining marker retained",
				"v4_rule", rem.V4.RuleOwned, "v4_route", rem.V4.RouteOwned,
				"v6_rule", rem.V6.RuleOwned, "v6_route", rem.V6.RouteOwned, "err", err)
		}
		return err
	}
	return nil
}

// reconcileOrphanedTProxyRoutes 启动/空载对账（C01/NT01）：
// 仅当持久化所有权标记文件存在（说明上一代实例曾实际创建过策略路由，例如 kill -9 残留）时，
// 才精确清理本项目的规则与路由；若清理失败则保留标记供下次重试。
func reconcileOrphanedTProxyRoutes(ctx context.Context, dataDir string, log *slog.Logger) {
	st, ok := loadTProxyOwnedMarker(dataDir)
	if !ok || !st.Any() {
		return
	}
	if log != nil {
		log.Info("reconciling orphaned snell tproxy policy routes from previous generation",
			"v4_owned", st.V4.Any(), "v6_owned", st.V6.Any())
	}
	if rem, err := cleanupOwnedTProxyRoutes(ctx, st, dataDir); err != nil && log != nil {
		log.Warn("reconcile orphaned snell tproxy policy routes incomplete; retaining marker for retry",
			"v4_remaining", rem.V4.Any(), "v6_remaining", rem.V6.Any(), "err", err)
	}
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

func isTransientUDPErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EINTR) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func waitGroupWithContext(wg *sync.WaitGroup, ctx context.Context) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

type trackedTCPPair struct {
	mu       sync.Mutex
	client   *net.TCPConn
	upstream *net.TCPConn
}

func (p *trackedTCPPair) setUpstream(u *net.TCPConn) {
	p.mu.Lock()
	p.upstream = u
	p.mu.Unlock()
}

func (p *trackedTCPPair) forceClose() {
	p.mu.Lock()
	c, u := p.client, p.upstream
	p.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if u != nil {
		_ = u.Close()
	}
}

// snellSniffer 承接 Snell 审计用户的 TCP REDIRECT 与 UDP TPROXY 透明协议嗅探和转发。
type snellSniffer struct {
	ctrl       *AuditController
	log        *slog.Logger
	dataDir    string
	ctx        context.Context
	cancel     context.CancelFunc
	localAddrs atomic.Pointer[map[netip.Addr]struct{}] // C05：定期原子刷新本机网卡地址集合

	readWG  sync.WaitGroup // TCP accept + UDP read + UDP reap 生产者协程
	replyWG sync.WaitGroup // UDP 上游回包协程
	tcpWG   sync.WaitGroup // 活跃透明 TCP 连接协程（N05）

	tcpMu     sync.Mutex
	activeTCP map[*trackedTCPPair]struct{}

	tcpV4Ln   *net.TCPListener
	tcpV4Port int
	tcpV6Ln   *net.TCPListener
	tcpV6Port int

	udpV4     *net.UDPConn
	udpV4Port int
	udpV6     *net.UDPConn
	udpV6Port int

	activeRouteState  tproxyRouteState // D01：当前完整就绪并运行的地址族所有权
	cleanupRouteState tproxyRouteState // D01：关闭时负责清理的完整所有权并集（含上代残留与部分回滚失败项）
	udpDegradeReason  string
	udpSessions       *snellUDPSessionTable

	unattrLogMu  sync.Mutex
	unattrLogAt  time.Time
	closeOnce    sync.Once
}

func startSnellSniffer(ctrl *AuditController, enableUDP bool, dataDir string, log *slog.Logger) (*snellSniffer, string, error) {
	if log == nil {
		log = slog.Default()
	}
	// NS03：TCP 透明监听仅绑定回环地址（127.0.0.1 与 ::1），拒绝来自外部网卡的直接连接。
	ln4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, "", fmt.Errorf("snell sniffer tcp4 listen: %w", err)
	}
	tcpV4Port := ln4.Addr().(*net.TCPAddr).Port

	var ln6 *net.TCPListener
	var tcpV6Port int
	if l6, err6 := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: 0}); err6 == nil {
		ln6 = l6
		tcpV6Port = l6.Addr().(*net.TCPAddr).Port
	}

	ctx, cancel := context.WithCancel(context.Background())
	initAddrs := collectHostLocalAddrs()
	s := &snellSniffer{
		ctrl:      ctrl,
		log:       log.With("component", "snell-sniff"),
		dataDir:   dataDir,
		ctx:       ctx,
		cancel:    cancel,
		activeTCP: make(map[*trackedTCPPair]struct{}),
		tcpV4Ln:   ln4,
		tcpV4Port: tcpV4Port,
		tcpV6Ln:   ln6,
		tcpV6Port: tcpV6Port,
	}
	s.localAddrs.Store(&initAddrs)

	// D01：无论本次是否启用 UDP，都先加载上代尚未确认清理的持久化所有权，避免正常关闭时遗失残留标记
	prevOwned, _ := loadTProxyOwnedMarker(dataDir)
	s.cleanupRouteState = prevOwned

	if enableUDP {
		var degradeReasons []string
		var partialPersist tproxyRouteState

		// N03：IPv4 三阶段独立初始化（监听 -> rule -> route），任一阶段失败回滚该族
		if uv4, err4 := listenUDPTProxy("udp4", "127.0.0.1:0", false); err4 != nil {
			degradeReasons = append(degradeReasons, "ipv4 listen: "+err4.Error())
		} else {
			rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
			own4, rErr := ensureFamilyTProxyRoute(rCtx, false, prevOwned.V4)
			rCancel()
			if rErr != nil {
				_ = uv4.Close()
				if own4.Any() {
					partialPersist.V4 = own4
				}
				degradeReasons = append(degradeReasons, "ipv4 route: "+rErr.Error())
			} else {
				s.udpV4 = uv4
				s.udpV4Port = uv4.LocalAddr().(*net.UDPAddr).Port
				s.activeRouteState.V4 = own4
			}
		}

		// N03：IPv6 三阶段独立初始化（监听 -> rule -> route），任一阶段失败仅回滚 IPv6
		if uv6, err6 := listenUDPTProxy("udp6", "[::1]:0", true); err6 != nil {
			degradeReasons = append(degradeReasons, "ipv6 listen: "+err6.Error())
		} else {
			rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
			own6, rErr := ensureFamilyTProxyRoute(rCtx, true, prevOwned.V6)
			rCancel()
			if rErr != nil {
				_ = uv6.Close()
				if own6.Any() {
					partialPersist.V6 = own6
				}
				degradeReasons = append(degradeReasons, "ipv6 route: "+rErr.Error())
			} else {
				s.udpV6 = uv6
				s.udpV6Port = uv6.LocalAddr().(*net.UDPAddr).Port
				s.activeRouteState.V6 = own6
			}
		}

		// D01：清理状态始终为「上代残留 ∪ 本次成功 ∪ 本次部分回滚失败」的完整并集
		s.cleanupRouteState = mergeTProxyRouteState(prevOwned, mergeTProxyRouteState(s.activeRouteState, partialPersist))

		// C01：初始化后写所有权标记失败必须视为 UDP 初始化失败并回滚新建的路由与监听
		if s.activeRouteState.Any() {
			if err := saveTProxyOwnedMarker(dataDir, s.cleanupRouteState); err != nil {
				degradeReasons = append(degradeReasons, "save ownership marker: "+err.Error())
				if s.udpV4 != nil {
					_ = s.udpV4.Close()
					s.udpV4 = nil
					s.udpV4Port = 0
				}
				if s.udpV6 != nil {
					_ = s.udpV6.Close()
					s.udpV6 = nil
					s.udpV6Port = 0
				}
				rbCtx, rbCancel := context.WithTimeout(context.Background(), 3*time.Second)
				rem, _ := cleanupOwnedTProxyRoutes(rbCtx, s.cleanupRouteState, dataDir)
				rbCancel()
				s.activeRouteState = tproxyRouteState{}
				s.cleanupRouteState = rem
			} else {
				maxSess := computeSnellUDPMaxSessions(readMemTotalBytes())
				s.udpSessions = newSnellUDPSessionTable(maxSess, snellSniffUDPIdleTimeout, s.logUDPSessionComplete)
			}
		} else if s.cleanupRouteState.Any() {
			_ = saveTProxyOwnedMarker(dataDir, s.cleanupRouteState)
		}
		if len(degradeReasons) > 0 {
			s.udpDegradeReason = strings.Join(degradeReasons, "; ")
			if s.udpV4 == nil && s.udpV6 == nil {
				s.log.Info("snell udp tproxy unavailable; continuing with tcp-only", "reason", s.udpDegradeReason)
			} else {
				s.log.Info("snell udp tproxy partial family degradation", "reason", s.udpDegradeReason)
			}
		}
	}

	s.readWG.Add(1)
	go s.refreshLocalAddrsLoop()

	s.readWG.Add(1)
	go s.acceptTCPLoop(s.tcpV4Ln)
	if s.tcpV6Ln != nil {
		s.readWG.Add(1)
		go s.acceptTCPLoop(s.tcpV6Ln)
	}

	if s.udpV4 != nil {
		s.readWG.Add(1)
		go s.readUDPLoop(s.udpV4)
	}
	if s.udpV6 != nil {
		s.readWG.Add(1)
		go s.readUDPLoop(s.udpV6)
	}
	if s.udpSessions != nil {
		s.readWG.Add(1)
		go s.reapUDPLoop()
	}

	s.log.Info("snell transparent sniffer started",
		"tcp_v4_port", s.tcpV4Port,
		"tcp_v6_port", s.tcpV6Port,
		"udp_v4_port", s.udpV4Port,
		"udp_v6_port", s.udpV6Port,
	)
	return s, s.udpDegradeReason, nil
}

func (s *snellSniffer) Ports() auditNFTSniffConfig {
	if s == nil {
		return auditNFTSniffConfig{}
	}
	return auditNFTSniffConfig{
		TCPV4Port: s.tcpV4Port,
		TCPV6Port: s.tcpV6Port,
		UDPV4Port: s.udpV4Port,
		UDPV6Port: s.udpV6Port,
	}
}

func (s *snellSniffer) UDPDegradeReason() string {
	if s == nil {
		return ""
	}
	return s.udpDegradeReason
}

func (s *snellSniffer) CloseUserSessions(userID int64) int {
	if s == nil || s.udpSessions == nil {
		return 0
	}
	return s.udpSessions.CloseUserSessions(userID)
}

// Close 按严格顺序释放嗅探器资源（N01 / N04 / N05 / NS01 / NT05）：
// 1) UDP 会话表标记关闭、拒绝新 Put；
// 2) 取消 ctx 并关闭 TCP/UDP 监听器，等待 readWG（受 ctx 约束）；
// 3) UDP CloseAll（关闭上游/回包套接字并触发访问日志回调），等待 replyWG（受 ctx 约束）；
// 4) TCP 三阶段关闭：停止接收 -> 有限排空 -> 强制关闭剩余连接并等待；
// 5) 仅在 cleanupShared==true 且本实例实际拥有路由时，精确删除本项目路由与标记文件（Detach 传 false 保留共享路由）。
func (s *snellSniffer) Close(ctx context.Context, cleanupShared bool) {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if ctx == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
		}

		// 1. 先拒绝新 UDP 会话写入（N04）
		if s.udpSessions != nil {
			s.udpSessions.MarkClosed()
		}

		// 2. 停止接收并关闭所有监听器
		s.cancel()
		if s.tcpV4Ln != nil {
			_ = s.tcpV4Ln.Close()
		}
		if s.tcpV6Ln != nil {
			_ = s.tcpV6Ln.Close()
		}
		if s.udpV4 != nil {
			_ = s.udpV4.Close()
		}
		if s.udpV6 != nil {
			_ = s.udpV6.Close()
		}

		// 等待收包/accept/reap 生产者退出（可被 ctx 打断，N04）
		if !waitGroupWithContext(&s.readWG, ctx) {
			s.log.Warn("snell sniffer close timed out waiting for reader loops")
		}

		// 3. 关闭全部存量 UDP 会话并写入访问日志（N04 / NT05），再等待回包协程退出
		if s.udpSessions != nil {
			s.udpSessions.CloseAll()
		}
		if !waitGroupWithContext(&s.replyWG, ctx) {
			s.log.Warn("snell sniffer close timed out waiting for udp reply loops")
		}

		// 4. TCP 三阶段关闭：有限排空 -> 强制关闭活跃连接 -> 短等待（N05）
		drainCtx, drainCancel := context.WithTimeout(ctx, snellSniffTCPShutdownDrainTimeout)
		drained := waitGroupWithContext(&s.tcpWG, drainCtx)
		drainCancel()
		if !drained {
			s.forceCloseAllTCP()
			forceCtx, forceCancel := context.WithTimeout(context.Background(), 1*time.Second)
			_ = waitGroupWithContext(&s.tcpWG, forceCtx)
			forceCancel()
		}

		// 5. D01：仅非 Detach 且存在任何待清理所有权（含成功启用、部分失败残留与上代残留）时精确清理；
		// 部分清理失败时保留剩余标记供下次重试，绝不丢失。
		if cleanupShared && s.cleanupRouteState.Any() {
			rCtx, rCancel := context.WithTimeout(context.Background(), 3*time.Second)
			if rem, err := cleanupOwnedTProxyRoutes(rCtx, s.cleanupRouteState, s.dataDir); err != nil && s.log != nil {
				s.log.Warn("snell sniffer route cleanup incomplete; retaining marker for retry",
					"v4_remaining", rem.V4.Any(), "v6_remaining", rem.V6.Any(), "err", err)
			}
			rCancel()
		}
	})
}

func (s *snellSniffer) registerTCP(pair *trackedTCPPair) {
	s.tcpMu.Lock()
	s.activeTCP[pair] = struct{}{}
	s.tcpMu.Unlock()
}

func (s *snellSniffer) unregisterTCP(pair *trackedTCPPair) {
	s.tcpMu.Lock()
	delete(s.activeTCP, pair)
	s.tcpMu.Unlock()
}

func (s *snellSniffer) forceCloseAllTCP() {
	s.tcpMu.Lock()
	pairs := make([]*trackedTCPPair, 0, len(s.activeTCP))
	for p := range s.activeTCP {
		pairs = append(pairs, p)
	}
	s.tcpMu.Unlock()
	for _, p := range pairs {
		p.forceClose()
	}
}

func (s *snellSniffer) acceptTCPLoop(ln *net.TCPListener) {
	defer s.readWG.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.tcpWG.Add(1)
		go s.handleTCPConn(conn)
	}
}

func (s *snellSniffer) handleTCPConn(conn *net.TCPConn) {
	defer s.tcpWG.Done()
	pair := &trackedTCPPair{client: conn}
	s.registerTCP(pair)
	defer func() {
		s.unregisterTCP(pair)
		_ = conn.Close()
	}()

	startTime := time.Now()

	// NS03：验证来源地址为本机地址
	var srcAddr netip.AddrPort
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ra != nil {
		if ip, ok := netip.AddrFromSlice(ra.IP); ok {
			srcAddr = netip.AddrPortFrom(ip.Unmap(), uint16(ra.Port))
		}
	}
	localAddrs := s.currentLocalAddrs()
	if !srcAddr.IsValid() || !isLocalOriginAddr(srcAddr.Addr(), localAddrs) {
		s.log.Warn("snell sniff tcp rejected non-local origin", "remote", conn.RemoteAddr())
		return
	}

	origDst, err := getOriginalDst(conn)
	if err != nil {
		s.log.Debug("snell sniff tcp getOriginalDst failed", "err", err)
		return
	}
	if isSnellAntiLoopDest(origDst, localAddrs, uint16(s.tcpV4Port), uint16(s.tcpV6Port), uint16(s.udpV4Port), uint16(s.udpV6Port)) {
		s.log.Debug("snell sniff tcp anti-loop dropped", "dst", origDst.String())
		return
	}

	// NS02：严格按唯一可验证的 UID 归属，不猜给唯一在线用户；无法确认时安全放行且不记归属。
	binding, attributed := s.resolveBinding("tcp", srcAddr, origDst)

	var prefix []byte
	var dec snellSniffDecision
	if attributed {
		cachedDomain := s.ctrl.dnsCache.Lookup(binding.Slot.Slot, origDst.Addr().Unmap().String())
		ar := s.ctrl.accessRules.Load()

		var sniffedProto, sniffedDomain string
		if !isSnellServerFirstPort(origDst.Port()) {
			var perr error
			prefix, sniffedProto, sniffedDomain, perr = router.PeekAndSniffTCPWithErr(conn, snellSniffTCPTimeout)
			if perr != nil {
				return
			}
		}

		dec = evalSnellSniffRules(ar, binding.UserID, origDst, cachedDomain, sniffedProto, sniffedDomain)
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
	pair.setUpstream(upConn)
	defer upConn.Close()

	var upBytes, downBytes int64
	if len(prefix) > 0 {
		n, werr := upConn.Write(prefix)
		upBytes += int64(n)
		if werr != nil {
			return
		}
	}

	// 直接对原始 *net.TCPConn 双向 io.Copy，保留 Linux splice(2) 零拷贝路径；
	// 任一方向半关闭后对另一方向设置有限排空超时，避免半关闭连接永久挂起（N05）。
	var relayWG sync.WaitGroup
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		n, _ := io.Copy(conn, upConn)
		downBytes = n
		_ = conn.CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(snellSniffTCPHalfCloseDrainTimeout))
	}()
	nUp, _ := io.Copy(upConn, conn)
	upBytes += nUp
	_ = upConn.CloseWrite()
	_ = upConn.SetReadDeadline(time.Now().Add(snellSniffTCPHalfCloseDrainTimeout))
	relayWG.Wait()

	if !attributed {
		return
	}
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
	defer s.readWG.Done()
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
		// NS03 + C05：仅接受来自最新本机地址集合的 TPROXY 重定向报文
		localAddrs := s.currentLocalAddrs()
		if !isLocalOriginAddr(srcAddr.Addr(), localAddrs) {
			continue
		}
		origDst, err := parseUDPOrigDstOOB(oob[:oobn])
		if err != nil {
			continue
		}
		if isSnellAntiLoopDest(origDst, localAddrs, uint16(s.tcpV4Port), uint16(s.tcpV6Port), uint16(s.udpV4Port), uint16(s.udpV6Port)) {
			continue
		}
		s.handleUDPPacket(srcAddr, origDst, buf[:n])
	}
}

func (s *snellSniffer) handleUDPPacket(srcAddr, origDst netip.AddrPort, payload []byte) {
	now := time.Now()
	key := snellUDPKey{Src: srcAddr, Dst: origDst}
	curPolicyGen := s.ctrl.policyGen.Load()

	if sess, ok := s.udpSessions.Get(key, now); ok {
		// C03 / NS04：校验会话（含阻断缓存与放行会话）的 bindingGen；绑定变化或撤销则失效并重新评估
		staleBinding := false
		if sess.attributed {
			curB, exists := s.ctrl.bindingByUID(sess.binding.Slot.UID)
			if !exists || curB.Gen != sess.bindingGen || curB.UserID != sess.binding.UserID {
				staleBinding = true
			}
		}
		if staleBinding {
			s.udpSessions.DeleteIf(key, sess)
			// fall through to fresh lookup/eval
		} else if sess.blocked {
			// C03：策略代次变化时失效阻断缓存，重新评估新规则
			if sess.attributed && sess.policyGen.Load() != curPolicyGen {
				s.udpSessions.DeleteIf(key, sess)
				// fall through to fresh eval
			} else {
				return
			}
		} else {
			// C03 / NS04：放行会话在策略更新后重新评估；不再命中规则时清空旧 ruleID/action
			if sess.attributed && sess.policyGen.Load() != curPolicyGen {
				cachedDomain := s.ctrl.dnsCache.Lookup(sess.binding.Slot.Slot, origDst.Addr().Unmap().String())
				ar := s.ctrl.accessRules.Load()
				proto, domain := router.SniffUDPPayload(payload)
				if proto == "" {
					proto = sess.proto
				}
				dec := evalSnellSniffRules(ar, sess.binding.UserID, origDst, cachedDomain, proto, domain)
				if dec.Blocked {
					s.udpSessions.DeleteIf(key, sess)
					blockedSess := &snellUDPSession{
						key:        key,
						blocked:    true,
						blockUntil: now.Add(snellSniffUDPBlockedTTL).UnixNano(),
						binding:    sess.binding,
						bindingGen: sess.bindingGen,
						attributed: true,
					}
					blockedSess.policyGen.Store(curPolicyGen)
					_, _ = s.udpSessions.Put(key, blockedSess, now)
					s.ctrl.emitHit(wire.AccessRuleHit{
						RuleID:      dec.Rule.ID,
						RuleName:    dec.Rule.Name,
						UserID:      sess.binding.UserID,
						Inbound:     sess.binding.Tag,
						Destination: dec.DestText,
						DestIP:      dec.DestIP,
						Action:      dec.Rule.Action,
						Time:        now.Unix(),
					})
					s.logAccessRecord(accesslog.Record{
						Time:        now.Format(time.RFC3339),
						Inbound:     sess.binding.Tag,
						UserID:      sess.binding.UserID,
						Destination: dec.DestText,
						DestIP:      dec.DestIP,
						Network:     "udp",
						RuleID:      dec.Rule.ID,
						Action:      wire.AccessRuleActionBlock,
						Protocol:    dec.Protocol,
					})
					return
				}
				sess.policyGen.Store(curPolicyGen)
				if dec.Hit {
					sess.ruleID.Store(dec.Rule.ID)
					sess.ruleAction.Store(dec.Rule.Action)
				} else {
					sess.ruleID.Store(0)
					sess.ruleAction.Store("")
				}
			}
			if sess.upstream != nil {
				n, err := sess.upstream.Write(payload)
				if err != nil {
					// N06：上游写入出现终止性错误时条件删除失效会话，下个包可立即重建
					if !isTransientUDPErr(err) {
						s.udpSessions.DeleteIf(key, sess)
					}
					return
				}
				if n > 0 {
					sess.upBytes.Add(uint64(n))
				}
			}
			return
		}
	}

	// NS02：唯一可验证的用户归属；无法确认时安全放行但不记归属
	binding, attributed := s.resolveBinding("udp", srcAddr, origDst)

	var dec snellSniffDecision
	if attributed {
		cachedDomain := s.ctrl.dnsCache.Lookup(binding.Slot.Slot, origDst.Addr().Unmap().String())
		ar := s.ctrl.accessRules.Load()
		proto, domain := router.SniffUDPPayload(payload)
		dec = evalSnellSniffRules(ar, binding.UserID, origDst, cachedDomain, proto, domain)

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
				binding:    binding,
				bindingGen: binding.Gen,
				attributed: true,
			}
			blockedSess.policyGen.Store(curPolicyGen)
			_, _ = s.udpSessions.Put(key, blockedSess, now)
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

	sess := &snellUDPSession{
		key:        key,
		startTime:  now,
		binding:    binding,
		bindingGen: binding.Gen,
		attributed: attributed,
		destText:   dec.DestText,
		destIP:     dec.DestIP,
		proto:      dec.Protocol,
		upstream:   upstream,
		replyConn:  replyConn,
	}
	sess.policyGen.Store(curPolicyGen)
	if dec.Hit {
		sess.ruleID.Store(dec.Rule.ID)
		sess.ruleAction.Store(dec.Rule.Action)
	}
	actual, inserted := s.udpSessions.Put(key, sess, now)
	if !inserted {
		sess.Close()
		if actual == nil || actual.blocked {
			return
		}
		if actual.upstream != nil {
			if n, werr := actual.upstream.Write(payload); werr == nil && n > 0 {
				actual.upBytes.Add(uint64(n))
			} else if werr != nil && !isTransientUDPErr(werr) {
				s.udpSessions.DeleteIf(key, actual)
			}
		}
		return
	}

	if n, werr := upstream.Write(payload); werr == nil && n > 0 {
		sess.upBytes.Add(uint64(n))
	} else if werr != nil && !isTransientUDPErr(werr) {
		s.udpSessions.DeleteIf(key, sess)
		return
	}

	s.replyWG.Add(1)
	go s.pumpUDPReply(sess)
}

func (s *snellSniffer) pumpUDPReply(sess *snellUDPSession) {
	defer s.replyWG.Done()
	// C04：池化 64 KiB 回包缓冲 + ReadMsgUDPAddrPort 检查 MSG_TRUNC，杜绝 >8 KiB 正常数据报被静默截断
	bufPtr := snellUDPReplyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer snellUDPReplyBufPool.Put(bufPtr)

	for {
		n, _, flags, _, err := sess.upstream.ReadMsgUDPAddrPort(buf, nil)
		if err != nil {
			if isTransientUDPErr(err) && s.ctx.Err() == nil {
				continue
			}
			// N06：终止性读取错误时按会话实例条件删除，避免后续包继续命中无回包协程的僵尸会话
			s.udpSessions.DeleteIf(sess.key, sess)
			return
		}
		if flags&syscall.MSG_TRUNC != 0 {
			if s.ctrl != nil {
				s.ctrl.udpTruncatedCount.Add(1)
			}
			if s.log != nil {
				s.log.Warn("snell sniff udp reply truncated; dropping packet", "dst", sess.key.Dst.String(), "read_bytes", n)
			}
			continue
		}
		if n <= 0 {
			continue
		}
		sess.touch(time.Now())
		sess.downBytes.Add(uint64(n))
		if _, werr := sess.replyConn.WriteToUDPAddrPort(buf[:n], sess.key.Src); werr != nil {
			if !isTransientUDPErr(werr) {
				s.udpSessions.DeleteIf(sess.key, sess)
				return
			}
		}
	}
}

func (s *snellSniffer) currentLocalAddrs() map[netip.Addr]struct{} {
	if ptr := s.localAddrs.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

// refreshLocalAddrsLoop 定期原子刷新本机网卡地址集合（C05），采集失败/为空时保留上次快照。
func (s *snellSniffer) refreshLocalAddrsLoop() {
	defer s.readWG.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if fresh := collectHostLocalAddrs(); len(fresh) > 0 {
				s.localAddrs.Store(&fresh)
			}
		}
	}
}

func (s *snellSniffer) reapUDPLoop() {
	defer s.readWG.Done()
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
	if sess == nil || sess.blocked || !sess.attributed {
		return
	}
	ruleAction, _ := sess.ruleAction.Load().(string)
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
		RuleID:      sess.ruleID.Load(),
		Action:      ruleAction,
		Protocol:    sess.proto,
	})
}

// resolveBinding 仅返回唯一、可验证的用户归属（NS02）。无法确认或存在歧义时返回 false 并限频计数。
func (s *snellSniffer) resolveBinding(network string, srcAddr, origDst netip.AddrPort) (auditUserBinding, bool) {
	uid, ambiguous, ok := lookupLocalSocketUID(network, srcAddr, origDst)
	if ok {
		if b, found := s.ctrl.bindingByUID(uid); found {
			return b, true
		}
	}
	cnt := s.ctrl.unattributedCount.Add(1)
	s.unattrLogMu.Lock()
	shouldLog := time.Since(s.unattrLogAt) >= 10*time.Second
	if shouldLog {
		s.unattrLogAt = time.Now()
	}
	s.unattrLogMu.Unlock()
	if shouldLog {
		s.log.Warn("snell sniff connection attribution unresolved; passing through without user attribution",
			"network", network,
			"src", srcAddr.String(),
			"dst", origDst.String(),
			"ambiguous", ambiguous,
			"unattributed_total", cnt,
		)
	}
	return auditUserBinding{}, false
}

func (s *snellSniffer) logAccessRecord(rec accesslog.Record) {
	if rec.Source == "" && rec.Inbound != "" && rec.UserID > 0 {
		var flowStart time.Time
		if rec.Time != "" {
			if parsed, err := time.Parse(time.RFC3339, rec.Time); err == nil {
				flowStart = parsed
			}
		}
		rec.Source = s.ctrl.resolveSource(rec.Inbound, rec.UserID, flowStart)
	}
	s.ctrl.mu.Lock()
	al := s.ctrl.accessLog
	s.ctrl.mu.Unlock()
	if al != nil {
		al.LogRecord(rec)
	}
}
