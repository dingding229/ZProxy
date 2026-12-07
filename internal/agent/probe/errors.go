// Package probe 实现 Agent 侧的一次性 REALITY 伪装目标检测（E5）与周期性 TCP 延迟探测（E6）。
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"zproxy/internal/wire"
)

var errNoResolvedIP = errors.New("probe: no resolved IP")

// classifyError 将错误归类为契约固定的 6 个取值之一：
// timeout | refused | dns | unreachable | tls | connect。
func classifyError(err error, inTLS bool) string {
	if err == nil {
		return ""
	}
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	case errors.As(err, &dnsErr) || errors.Is(err, errNoResolvedIP):
		return "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	case inTLS:
		return "tls"
	default:
		return "connect"
	}
}

func isCertVerifyError(err error) bool {
	if err == nil {
		return false
	}
	var certVerifyErr *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	var unknownAuthErr x509.UnknownAuthorityError
	var invalidErr x509.CertificateInvalidError
	var sysRootsErr x509.SystemRootsError
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &unknownAuthErr) ||
		errors.As(err, &invalidErr) ||
		errors.As(err, &sysRootsErr)
}

func newResolver(dnsServers []string) *net.Resolver {
	if len(dnsServers) == 0 {
		return net.DefaultResolver
	}
	servers := make([]string, 0, len(dnsServers))
	for _, s := range dnsServers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			var lastErr error
			for _, srv := range servers {
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// resolveHost 解析 host，遵守 OutboundSpec.DisableIPv6 与自定义 DNS。
func resolveHost(ctx context.Context, host string, outbound wire.OutboundSpec) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if outbound.DisableIPv6 && addr.Is6() {
			return netip.Addr{}, syscall.ENETUNREACH
		}
		return addr, nil
	}

	network := "ip"
	if outbound.DisableIPv6 {
		network = "ip4"
	}
	r := newResolver(outbound.DNS)
	addrs, err := r.LookupNetIP(ctx, network, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		a = a.Unmap()
		if outbound.DisableIPv6 && a.Is6() {
			continue
		}
		return a, nil
	}
	return netip.Addr{}, errNoResolvedIP
}

// DialTCP 使用 OutboundSpec 解析并建立 TCP 连接，返回耗时（毫秒）与错误。
func DialTCP(ctx context.Context, addr string, outbound wire.OutboundSpec) (time.Duration, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	ip, err := resolveHost(ctx, host, outbound)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	elapsed := time.Since(start)
	if conn != nil {
		_ = conn.Close()
	}
	return elapsed, err
}
