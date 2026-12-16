package server

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var forwardDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

type forwardInput struct {
	Name        string
	Listen      string
	SendThrough string
	Port        int
	Network     string
	Targets     []wire.ForwardTarget
	HealthCheck bool
	ConnLog     bool
	UDPIdleSec  int
	Remark      string
}

type validatedForward struct {
	Name        string
	Listen      string
	SendThrough string
	Port        int
	Network     string
	Targets     []wire.ForwardTarget
	HealthCheck bool
	ConnLog     bool
	UDPIdleSec  int
	Remark      string
}

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// validateForwardListen 校验并规范化转发规则的入口监听 IP（空串默认 "::"）。
// 拒绝带 zone 的地址、组播地址与 IPv4 受限广播地址（255.255.255.255）。
func validateForwardListen(raw string) (string, netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "::", netip.IPv6Unspecified(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", netip.Addr{}, fmt.Errorf("listen must be a valid IP address without zone")
	}
	addr = addr.Unmap()
	if addr.IsMulticast() || addr == ipv4LimitedBroadcast {
		return "", netip.Addr{}, fmt.Errorf("listen IP %q cannot be multicast or broadcast", s)
	}
	return addr.String(), addr, nil
}

// validateForwardSendThrough 校验并规范化转发规则的出口源 IP（空串表示系统默认）。
// 拒绝带 zone 的地址、未指定地址（0.0.0.0 / ::）、组播地址与 IPv4 受限广播地址。
func validateForwardSendThrough(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", fmt.Errorf("send_through must be a valid IP address without zone")
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() || addr == ipv4LimitedBroadcast {
		return "", fmt.Errorf("send_through IP %q cannot be unspecified, multicast, or broadcast", s)
	}
	return addr.String(), nil
}

// checkForwardLocalAddrWarnings 检查 listen / send_through 是否在节点上报的 local_addrs 中。
// 不阻断保存，仅返回提示文案，方便离线预设或浮动 IP 场景。
func checkForwardLocalAddrWarnings(node store.Node, listen, sendThrough string) []string {
	checkListen := listen != "" && listen != "::" && listen != "0.0.0.0"
	checkSendThrough := sendThrough != ""
	if !checkListen && !checkSendThrough {
		return nil
	}
	localAddrs := store.ParseNodeLocalAddrs(node.LocalAddrsJSON)
	localSet := make(map[string]struct{}, len(localAddrs))
	for _, a := range localAddrs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(a.IP)); err == nil && ip.IsValid() {
			localSet[ip.Unmap().String()] = struct{}{}
		}
	}
	var warnings []string
	if checkListen {
		if len(localSet) == 0 {
			warnings = append(warnings, fmt.Sprintf("服务器 %s 尚未上报本机地址列表，无法确认监听地址 %s 是否存在于该服务器", node.Name, listen))
		} else if _, ok := localSet[listen]; !ok {
			warnings = append(warnings, fmt.Sprintf("监听地址 %s 不在服务器 %s 当前上报的本机地址列表中，下发后可能绑定失败", listen, node.Name))
		}
	}
	if checkSendThrough {
		if len(localSet) == 0 {
			warnings = append(warnings, fmt.Sprintf("服务器 %s 尚未上报本机地址列表，无法确认出口源地址 %s 是否存在于该服务器", node.Name, sendThrough))
		} else if _, ok := localSet[sendThrough]; !ok {
			warnings = append(warnings, fmt.Sprintf("出口源地址 %s 不在服务器 %s 当前上报的本机地址列表中，转发连接目标时可能绑定失败", sendThrough, node.Name))
		}
	}
	return warnings
}

func normalizeHostOrIP(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.IsValid() && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	return s
}

// validateRelayTargetHost 校验多跳转发中指定的连接下一跳 IP（FWDHOP）：
// - 允许为空；
// - 非空时必须属于上游节点上报的 local_addrs，或等于上游节点的 address / relay_address，否则返回错误（400）；
// - 若上游转发的 listen 为具体 IP（非空、非 :: / 0.0.0.0）且与所选值不一致，返回非阻断 warning。
func validateRelayTargetHost(raw string, upNode store.Node, upFwd store.Forward) (string, []string, error) {
	norm := normalizeHostOrIP(raw)
	if norm == "" {
		return "", nil, nil
	}

	allowed := false
	for _, la := range store.ParseNodeLocalAddrs(upNode.LocalAddrsJSON) {
		if normalizeHostOrIP(la.IP) == norm {
			allowed = true
			break
		}
	}
	if !allowed {
		if nodeAddr := normalizeHostOrIP(upNode.Address); nodeAddr != "" && strings.EqualFold(nodeAddr, norm) {
			allowed = true
		}
	}
	if !allowed {
		if relayAddr := normalizeHostOrIP(upNode.RelayAddress); relayAddr != "" && strings.EqualFold(relayAddr, norm) {
			allowed = true
		}
	}
	if !allowed {
		return "", nil, fmt.Errorf("relay_target_host %q must be in upstream node's local_addrs or equal to upstream node's address/relay_address", strings.TrimSpace(raw))
	}

	var warnings []string
	upListenRaw := strings.TrimSpace(upFwd.Listen)
	if strings.HasPrefix(upListenRaw, "[") && strings.HasSuffix(upListenRaw, "]") {
		upListenRaw = strings.TrimSpace(upListenRaw[1 : len(upListenRaw)-1])
	}
	if upListenRaw != "" {
		if addr, err := netip.ParseAddr(upListenRaw); err == nil && addr.IsValid() && addr.Zone() == "" {
			u := addr.Unmap()
			if !u.IsUnspecified() && !strings.EqualFold(u.String(), norm) {
				warnings = append(warnings, fmt.Sprintf("上游转发 %s 仅监听入口 IP %s，与连接下一跳 IP %s 不一致，可能无法连通", upFwd.Name, u.String(), norm))
			}
		}
	}
	return norm, warnings, nil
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
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return validatedForward{}, "bad_request", "name is required and must be at most 100 characters"
	}

	listen, listenAddr, err := validateForwardListen(in.Listen)
	if err != nil {
		return validatedForward{}, "bad_request", err.Error()
	}

	sendThrough, err := validateForwardSendThrough(in.SendThrough)
	if err != nil {
		return validatedForward{}, "bad_request", err.Error()
	}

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

	if in.UDPIdleSec != 0 && (in.UDPIdleSec < 10 || in.UDPIdleSec > 3600) {
		return validatedForward{}, "bad_request", "udp_idle_sec must be 0 or between 10 and 3600"
	}

	return validatedForward{
		Name:        name,
		Listen:      listen,
		SendThrough: sendThrough,
		Port:        in.Port,
		Network:     network,
		Targets:     normTargets,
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
