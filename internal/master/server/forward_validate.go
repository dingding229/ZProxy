package server

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

var forwardDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

type forwardInput struct {
	Name        string
	Listen      string
	Port        int
	Network     string
	Targets     []wire.ForwardTarget
	Balance     string
	HealthCheck bool
	ConnLog     bool
	UDPIdleSec  int
	Remark      string
}

type validatedForward struct {
	Name        string
	Listen      string
	Port        int
	Network     string
	Targets     []wire.ForwardTarget
	Balance     string
	HealthCheck bool
	ConnLog     bool
	UDPIdleSec  int
	Remark      string
}

// validForwardRemote 参照 Forward-Go 的 validRemote 校验单个 host:port 目标地址。
func validForwardRemote(v string) bool {
	h, p, err := net.SplitHostPort(v)
	if err != nil || h == "" {
		return false
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 || strings.TrimLeft(p, "0123456789") != "" {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		// IPv6 必须带方括号，IPv4 不得带方括号
		isBracketed := strings.HasPrefix(v, "[")
		return isBracketed == ip.Is6()
	}
	if strings.HasPrefix(v, "[") {
		return false
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	// 拒绝全数字加点（畸形 IPv4）
	if strings.Contains(h, ".") && strings.Trim(h, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !forwardDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validateForward(in forwardInput, nodeAddress string) (validatedForward, string, string) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 100 {
		return validatedForward{}, "bad_request", "name is required and must be at most 100 characters"
	}

	listen := strings.TrimSpace(in.Listen)
	if listen == "" {
		listen = "::"
	}
	listenAddr, err := netip.ParseAddr(listen)
	if err != nil {
		return validatedForward{}, "bad_request", "listen must be a valid IP address"
	}
	listen = listenAddr.String()

	if in.Port < 1 || in.Port > 65535 {
		return validatedForward{}, "bad_request", "port must be between 1 and 65535"
	}

	network := strings.TrimSpace(in.Network)
	switch network {
	case wire.ForwardNetTCP, wire.ForwardNetUDP, wire.ForwardNetTCPUDP:
	default:
		return validatedForward{}, "bad_request", "network must be tcp, udp, or tcp+udp"
	}

	if len(in.Targets) < 1 || len(in.Targets) > 16 {
		return validatedForward{}, "bad_request", "targets must contain between 1 and 16 entries"
	}

	normTargets := make([]wire.ForwardTarget, 0, len(in.Targets))
	for i, t := range in.Targets {
		addr := strings.TrimSpace(t.Addr)
		if !validForwardRemote(addr) {
			return validatedForward{}, "bad_request", fmt.Sprintf("targets[%d].addr %q must be a valid host:port", i, addr)
		}
		if t.Weight < 0 || t.Weight > 100 {
			return validatedForward{}, "bad_request", fmt.Sprintf("targets[%d].weight must be between 0 and 100", i)
		}
		if isSelfLoopTarget(addr, listenAddr, in.Port, nodeAddress) {
			return validatedForward{}, "bad_request", fmt.Sprintf("targets[%d].addr %q points to this forward's own listen address", i, addr)
		}
		normTargets = append(normTargets, wire.ForwardTarget{
			Addr:   addr,
			Weight: t.Weight,
		})
	}

	balance := strings.TrimSpace(in.Balance)
	if balance == "" {
		balance = wire.BalanceRoundRobin
	}
	switch balance {
	case wire.BalanceRoundRobin, wire.BalanceIPHash, wire.BalanceFailover:
	default:
		return validatedForward{}, "bad_request", "balance must be failover, roundrobin, or iphash"
	}

	if balance == wire.BalanceFailover {
		if !in.HealthCheck {
			return validatedForward{}, "bad_request", "failover requires health_check to be enabled"
		}
		if len(normTargets) < 2 {
			return validatedForward{}, "bad_request", "failover requires at least 2 targets"
		}
	}

	if in.UDPIdleSec != 0 && (in.UDPIdleSec < 10 || in.UDPIdleSec > 3600) {
		return validatedForward{}, "bad_request", "udp_idle_sec must be 0 or between 10 and 3600"
	}

	return validatedForward{
		Name:        name,
		Listen:      listen,
		Port:        in.Port,
		Network:     network,
		Targets:     normTargets,
		Balance:     balance,
		HealthCheck: in.HealthCheck,
		ConnLog:     in.ConnLog,
		UDPIdleSec:  in.UDPIdleSec,
		Remark:      strings.TrimSpace(in.Remark),
	}, "", ""
}

// isSelfLoopTarget 检测目标是否指向本节点上同一转发规则自身的监听地址。
func isSelfLoopTarget(targetAddr string, listenAddr netip.Addr, listenPort int, nodeAddress string) bool {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != listenPort {
		return false
	}

	// 若目标 host 与节点对外地址一致且端口相同，判定为自环
	nodeHost := strings.TrimSpace(nodeAddress)
	if nodeHost != "" && strings.EqualFold(host, nodeHost) {
		return true
	}

	// localhost 等价回环
	if strings.EqualFold(host, "localhost") {
		return listenAddr.IsUnspecified() || listenAddr.IsLoopback()
	}

	targetIP, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	tIP := targetIP.Unmap()
	lIP := listenAddr.Unmap()

	if tIP == lIP {
		return true
	}
	if lIP.IsUnspecified() {
		// 监听 :: 或 0.0.0.0 时，同端口的回环或未指定地址必指向本机自身
		if tIP.IsUnspecified() {
			return true
		}
		if tIP.IsLoopback() {
			if lIP.Is6() || tIP.Is4() {
				return true
			}
		}
	}
	return false
}
