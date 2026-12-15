package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"zproxy/internal/agent/portguard"
	"zproxy/internal/wire"
)

const (
	maxPortCheckCount   = 1000
	maxPortCheckTimeout = 3 * time.Second
)

// PortCheckDeps 允许单测注入自定义的 /proc 扫描器、zproxy 已知端口与试绑定函数。
type PortCheckDeps struct {
	Scanner   *portguard.Scanner
	ZProxyTCP map[int]bool
	ZProxyUDP map[int]bool
	TryBind   func(ctx context.Context, proto, listen string, port int) error
}

// RunPortCheck 在 Agent 本地按与真实监听相同的地址族与 socket 方式逐个试绑定并立即关闭，
// 发现冲突时结合 /proc 解析进程名与归类（含仅监听回环的程序），总时长不超过 3 秒。
func RunPortCheck(ctx context.Context, req wire.ProbeRun, deps PortCheckDeps) wire.ProbeRunResp {
	resp := wire.ProbeRunResp{
		Kind: wire.ProbeKindPortCheck,
		PortCheck: &wire.PortCheckResp{
			Conflicts: []wire.PortConflict{},
		},
	}
	if req.PortCheck == nil {
		return resp
	}

	timeout := maxPortCheckTimeout
	if req.TimeoutSec > 0 && time.Duration(req.TimeoutSec)*time.Second < timeout {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pc := req.PortCheck
	protos := expandCheckProtos(pc.Network)
	if len(protos) == 0 {
		return resp
	}

	exclude := make(map[int]bool, len(pc.ExcludePorts))
	for _, p := range pc.ExcludePorts {
		if p >= 1 && p <= 65535 {
			exclude[p] = true
		}
	}

	ports := expandCheckPorts(pc.Ports, pc.Ranges, exclude, maxPortCheckCount)
	if len(ports) == 0 {
		return resp
	}

	tryBind := deps.TryBind
	if tryBind == nil {
		tryBind = defaultTryBind
	}

	conflictPorts := make(map[int]bool)
	var conflicts []wire.PortConflict
	checked := 0

	for _, port := range ports {
		if checkCtx.Err() != nil {
			break
		}
		checked++
		for _, proto := range protos {
			if checkCtx.Err() != nil {
				break
			}
			err := tryBind(checkCtx, proto, pc.Listen, port)
			if err == nil {
				continue
			}
			reason := classifyBindError(err)
			conflictPorts[port] = true
			conflicts = append(conflicts, wire.PortConflict{
				Port:   port,
				Proto:  proto,
				Reason: reason,
				Error:  err.Error(),
			})
		}
	}

	if len(conflictPorts) > 0 {
		scanner := deps.Scanner
		if scanner == nil {
			scanner = portguard.DefaultScanner()
		}
		owners := scanner.LookupListeners(conflictPorts, deps.ZProxyTCP, deps.ZProxyUDP)
		for i := range conflicts {
			key := portguard.ListenerKey{Proto: conflicts[i].Proto, Port: conflicts[i].Port}
			if owner, ok := owners[key]; ok {
				conflicts[i].Process = owner.Process
				conflicts[i].Kind = owner.Kind
			}
		}
	}

	if conflicts == nil {
		conflicts = []wire.PortConflict{}
	}
	resp.PortCheck.Conflicts = conflicts
	resp.PortCheck.Checked = checked
	return resp
}

func expandCheckProtos(network string) []string {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	case "tcp+udp", "both":
		return []string{"tcp", "udp"}
	default:
		return nil
	}
}

func expandCheckPorts(ports []int, ranges []wire.PortRange, exclude map[int]bool, limit int) []int {
	seen := make(map[int]bool)
	var out []int
	add := func(p int) bool {
		if p < 1 || p > 65535 || exclude[p] || seen[p] {
			return true
		}
		seen[p] = true
		out = append(out, p)
		return len(out) < limit
	}
	for _, p := range ports {
		if !add(p) {
			break
		}
	}
	if len(out) < limit {
		for _, r := range ranges {
			if r.Start < 1 || r.End < r.Start || r.End > 65535 {
				continue
			}
			for p := r.Start; p <= r.End; p++ {
				if !add(p) {
					break
				}
			}
			if len(out) >= limit {
				break
			}
		}
	}
	sort.Ints(out)
	return out
}

func resolveListenNetworkAddr(proto, listen string, port int) (string, string) {
	l := strings.TrimSpace(listen)
	if l == "" {
		l = "::"
	}
	addr := net.JoinHostPort(l, strconv.Itoa(port))
	ip, err := netip.ParseAddr(l)
	if err != nil {
		return proto, addr
	}
	if ip.Is4() {
		return proto + "4", addr
	}
	if ip.IsUnspecified() {
		return proto, addr
	}
	return proto + "6", addr
}

func defaultTryBind(ctx context.Context, proto, listen string, port int) error {
	network, addr := resolveListenNetworkAddr(proto, listen, port)
	var lc net.ListenConfig
	if proto == "tcp" {
		ln, err := lc.Listen(ctx, network, addr)
		if err != nil {
			// 纯 IPv4 主机上 "::" 可能报 EAFNOSUPPORT，回退 0.0.0.0 试绑定以与真实监听一致
			if isIPv6Unavailable(err) && isWildcardV6(listen) {
				ln4, err4 := lc.Listen(ctx, "tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
				if err4 == nil {
					_ = ln4.Close()
					return nil
				}
				return err4
			}
			return err
		}
		_ = ln.Close()
		return nil
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		if isIPv6Unavailable(err) && isWildcardV6(listen) {
			pc4, err4 := lc.ListenPacket(ctx, "udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
			if err4 == nil {
				_ = pc4.Close()
				return nil
			}
			return err4
		}
		return err
	}
	_ = pc.Close()
	return nil
}

func isWildcardV6(listen string) bool {
	l := strings.TrimSpace(listen)
	return l == "" || l == "::"
}

func isIPv6Unavailable(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

func classifyBindError(err error) string {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return "in_use"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "permission"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "addr_not_available"
	default:
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "permission denied") {
			return "permission"
		}
		if strings.Contains(msg, "cannot assign requested address") {
			return "addr_not_available"
		}
		return "in_use"
	}
}
