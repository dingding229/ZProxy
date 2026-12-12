// Package safehttp 提供防 SSRF 的公共 HTTP 客户端与连接期 IP 校验工具。
//
// 核心防护：
//   - 默认 Proxy=nil，禁止通过 HTTP_PROXY/HTTPS_PROXY 绕过目标地址校验；
//   - 连接期单次解析 DNS，校验全部解析结果 IP 后按字面 IP 拨号，防止 DNS Rebinding；
//   - 始终拒绝链路本地（169.254.0.0/16、fe80::/10）、云元数据（169.254.169.254、100.100.100.200、fd00:ec2::254）、
//     多播、未指定地址，以及内嵌受限 IPv4 的 IPv6 过渡前缀（NAT64、6to4、IPv4-compatible、Teredo）；
//   - 默认同时拒绝回环与私网地址；调用方可按需通过 AllowPrivateIP / AllowLoopback 放开内网（云元数据与链路本地仍强制拒绝）；
//   - 重定向逐跳校验协议与次数上限。
package safehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"zproxy/internal/master/ipgeo"
)

const (
	DefaultTimeout      = 30 * time.Second
	DefaultMaxRedirects = 3
)

var (
	ErrBlockedAddress   = errors.New("safehttp: blocked target address")
	ErrTooManyRedirects = errors.New("safehttp: too many redirects")
	ErrInvalidScheme    = errors.New("safehttp: unsupported URL scheme")

	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	v4CompatV6Prefix     = netip.MustParsePrefix("::/96")
	teredoPrefix         = netip.MustParsePrefix("2001::/32")

	// 云厂商元数据地址（即便开启 AllowPrivateIP 也绝不放行）。
	cloudMetadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("fd00:ec2::254"),
	}
)

// Options 配置安全 HTTP 客户端行为。
type Options struct {
	Timeout         time.Duration
	MaxRedirects    int // 0 使用默认 3；<0 禁止重定向
	AllowPrivateIP  bool
	AllowLoopback   bool
	RequireHTTPS    bool
	TLSClientConfig *tls.Config
	Proxy           func(*http.Request) (*url.URL, error)
}

// normalizeIP 将 IPv4-mapped IPv6 还原为 IPv4 并剥离 IPv6 Zone ID，
// 确保所有 SSRF 校验规则与拨号地址一致，防止带 Zone ID 的地址绕过前缀/元数据比对。
func normalizeIP(ip netip.Addr) netip.Addr {
	if !ip.IsValid() {
		return ip
	}
	return ip.Unmap().WithZone("")
}

func isCloudMetadataIP(ip netip.Addr) bool {
	ip = normalizeIP(ip)
	for _, m := range cloudMetadataAddrs {
		if ip == m {
			return true
		}
	}
	return false
}

// IsBlockedIP 判断目标 IP 是否应被拒绝。
// 链路本地、云元数据、多播、未指定地址及内嵌上述地址的 IPv6 过渡前缀在任何模式下均被拒绝。
func IsBlockedIP(ip netip.Addr, allowPrivate, allowLoopback bool) bool {
	if !ip.IsValid() {
		return true
	}
	ip = normalizeIP(ip)

	// 强制禁止项（不受 allowPrivate / allowLoopback 影响）
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || isCloudMetadataIP(ip) {
		return true
	}

	// 回环地址优先于 ::/96 判定（::1 是 IPv6 回环，不是 IPv4-compatible 地址）
	if ip.IsLoopback() {
		return !allowLoopback
	}

	// IPv6 过渡前缀（内嵌 IPv4 递归按相同策略判定）
	if ip.Is6() {
		if nat64LocalPrefix.Contains(ip) && !allowPrivate {
			return true
		}
		b := ip.As16()
		if nat64WellKnownPrefix.Contains(ip) || v4CompatV6Prefix.Contains(ip) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if IsBlockedIP(embedded, allowPrivate, allowLoopback) {
				return true
			}
		}
		if sixToFourPrefix.Contains(ip) {
			embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if IsBlockedIP(embedded, allowPrivate, allowLoopback) {
				return true
			}
		}
		if teredoPrefix.Contains(ip) {
			embedded := netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff})
			if IsBlockedIP(embedded, allowPrivate, allowLoopback) {
				return true
			}
		}
	}

	if ip.IsPrivate() || ipgeo.IsPrivateIP(ip) || !ip.IsGlobalUnicast() {
		return !allowPrivate
	}
	return false
}

// SafeDialContext 返回连接期校验目标 IP 的 DialContext 函数（单次解析 + 按字面 IP 拨号，防 DNS Rebinding）。
func SafeDialContext(allowPrivate, allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("safehttp: invalid address %q: %w", addr, err)
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			ip = normalizeIP(ip)
			if IsBlockedIP(ip, allowPrivate, allowLoopback) {
				return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("safehttp: resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("safehttp: no IP resolved for %q", host)
		}
		// 任一解析结果命中受限地址即拒绝，防止多记录 DNS 绕过
		valid := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			ip = normalizeIP(ip)
			if IsBlockedIP(ip, allowPrivate, allowLoopback) {
				return nil, fmt.Errorf("%w: %s resolved to %s", ErrBlockedAddress, host, ip.String())
			}
			valid = append(valid, ip)
		}
		var lastErr error
		for _, ip := range valid {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

// NewTransport 按指定选项构造防 SSRF 的 *http.Transport。
func NewTransport(opts Options) *http.Transport {
	return &http.Transport{
		Proxy:                 opts.Proxy, // 默认为 nil，禁止走环境变量代理绕过
		DialContext:           SafeDialContext(opts.AllowPrivateIP, opts.AllowLoopback),
		TLSClientConfig:       opts.TLSClientConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}

// NewClient 按指定选项构造防 SSRF 的 *http.Client（逐跳校验重定向协议与次数上限）。
func NewClient(opts Options) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects == 0 {
		maxRedirects = DefaultMaxRedirects
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewTransport(opts),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if maxRedirects < 0 || len(via) > maxRedirects {
				return ErrTooManyRedirects
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if opts.RequireHTTPS {
				if scheme != "https" {
					return fmt.Errorf("%w: redirect to %s requires https", ErrInvalidScheme, scheme)
				}
			} else if scheme != "http" && scheme != "https" {
				return fmt.Errorf("%w: redirect to %s", ErrInvalidScheme, scheme)
			}
			return nil
		},
	}
}

// RedactURL 去除 URL 中的用户信息、查询串与 fragment，用于日志与错误展示。
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		if at := strings.IndexByte(raw, '@'); at >= 0 {
			if scheme := strings.Index(raw, "://"); scheme >= 0 && scheme+3 < at {
				raw = raw[:scheme+3] + raw[at+1:]
			}
		}
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
