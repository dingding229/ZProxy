package extsub

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/safehttp"
)

const (
	UserAgentDefault = "ZProxy-ExtSub/1.0"
	UserAgentClash   = "clash.meta"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	ErrBodyTooLarge = errors.New("extsub: response body exceeds limit")
	ErrBlockedHost  = errors.New("extsub: blocked target host")
)

// FetchOptions 控制单次外部订阅拉取。
type FetchOptions struct {
	MaxBytes      int64
	Timeout       time.Duration
	UAMode        string // default | clash
	ETag          string
	SelfHosts     []string // 主控面板/订阅域名（禁止拉取自身）
	TestAllowCIDR string   // 为空时读取环境变量 TestAllowCIDREnv
}

// FetchResult 表示单次外部订阅拉取结果。
type FetchResult struct {
	Body        []byte
	ETag        string
	NotModified bool
}

// Fetcher 提供严格防 SSRF 与防 zip bomb 的外部订阅拉取器。
type Fetcher struct {
	Resolver   *net.Resolver
	LocalAddrs func() ([]netip.Addr, error)
}

// NewFetcher 创建默认拉取器。
func NewFetcher() *Fetcher {
	return &Fetcher{
		Resolver:   net.DefaultResolver,
		LocalAddrs: defaultLocalInterfaceAddrs,
	}
}

func defaultLocalInterfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if parsed, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, parsed.Unmap().WithZone(""))
		}
	}
	return out, nil
}

func parseAllowPrefixes(raw string) []netip.Prefix {
	raw = strings.TrimSpace(readTestAllowCIDR(raw))
	if raw == "" {
		return nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p)
			continue
		}
		if a, err := netip.ParseAddr(part); err == nil {
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func isAllowedByTestCIDR(ip netip.Addr, allow []netip.Prefix) bool {
	if len(allow) == 0 {
		return false
	}
	ip = ip.Unmap().WithZone("")
	// 即使在测试白名单模式下，云元数据与未指定/组播地址也绝不放行
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if ip == netip.MustParseAddr("169.254.169.254") ||
		ip == netip.MustParseAddr("100.100.100.200") ||
		ip == netip.MustParseAddr("fd00:ec2::254") {
		return false
	}
	for _, p := range allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateURLBasic 校验订阅 URL 仅允许 http/https 且包含非空主机名。
func ValidateURLBasic(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: 订阅链接不能为空", ErrInvalidInput)
	}
	if len(raw) > 2048 {
		return nil, fmt.Errorf("%w: 订阅链接长度不能超过 2048 字符", ErrInvalidInput)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: 订阅链接格式无效", ErrInvalidInput)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: 仅支持 http 或 https 链接", safehttp.ErrInvalidScheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("%w: 订阅链接缺少主机名", ErrInvalidInput)
	}
	return u, nil
}

// ExtractURLHost 从 URL 中仅提取脱敏后的主机名（用于列表与管理端只读展示）。
func ExtractURLHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Fetch 拉取外部订阅内容，拨号时严格校验目标 IP，防御 DNS Rebinding、重定向跳入内网与压缩炸弹。
func (f *Fetcher) Fetch(ctx context.Context, rawURL string, opts FetchOptions) (FetchResult, error) {
	parsedURL, err := ValidateURLBasic(rawURL)
	if err != nil {
		return FetchResult{}, err
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = time.Duration(DefaultFetchTimeoutSec) * time.Second
	}

	resolver := f.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	allowPrefixes := parseAllowPrefixes(opts.TestAllowCIDR)

	// 收集本机网卡 IP 与主控自身域名/IP，用于拨号期拦截
	blockedIPs := make(map[netip.Addr]struct{})
	blockedHosts := make(map[string]struct{})
	if f.LocalAddrs != nil {
		if locals, lerr := f.LocalAddrs(); lerr == nil {
			for _, a := range locals {
				a = a.Unmap().WithZone("")
				if !isAllowedByTestCIDR(a, allowPrefixes) {
					blockedIPs[a] = struct{}{}
				}
			}
		}
	}
	for _, h := range opts.SelfHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if u, uerr := url.Parse(h); uerr == nil && u.Hostname() != "" {
			h = strings.ToLower(u.Hostname())
		}
		blockedHosts[h] = struct{}{}
		if ip, ierr := netip.ParseAddr(h); ierr == nil {
			blockedIPs[ip.Unmap().WithZone("")] = struct{}{}
		} else if ips, rerr := resolver.LookupNetIP(ctx, "ip", h); rerr == nil {
			for _, ip := range ips {
				blockedIPs[ip.Unmap().WithZone("")] = struct{}{}
			}
		}
	}

	isBlocked := func(ip netip.Addr) bool {
		if !ip.IsValid() {
			return true
		}
		ip = ip.Unmap().WithZone("")
		if _, self := blockedIPs[ip]; self {
			return true
		}
		if isAllowedByTestCIDR(ip, allowPrefixes) {
			return false
		}
		if cgnatPrefix.Contains(ip) {
			return true
		}
		return safehttp.IsBlockedIP(ip, false, false)
	}

	checkHost := func(host string) error {
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "" {
			return fmt.Errorf("%w: empty host", ErrBlockedHost)
		}
		if _, self := blockedHosts[h]; self {
			return fmt.Errorf("%w: self panel host is forbidden", ErrBlockedHost)
		}
		return nil
	}

	if err := checkHost(parsedURL.Hostname()); err != nil {
		return FetchResult{}, err
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	dialContext := func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, port, serr := net.SplitHostPort(addr)
		if serr != nil {
			return nil, fmt.Errorf("invalid dial address: %w", serr)
		}
		if herr := checkHost(host); herr != nil {
			return nil, herr
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			ip = ip.Unmap().WithZone("")
			if isBlocked(ip) {
				return nil, fmt.Errorf("%w: %s", safehttp.ErrBlockedAddress, ip.String())
			}
			return dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, rerr := resolver.LookupNetIP(dctx, "ip", host)
		if rerr != nil {
			return nil, fmt.Errorf("resolve host failed: %w", rerr)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP resolved for host")
		}
		valid := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			ip = ip.Unmap().WithZone("")
			if isBlocked(ip) {
				return nil, fmt.Errorf("%w: resolved to %s", safehttp.ErrBlockedAddress, ip.String())
			}
			valid = append(valid, ip)
		}
		var lastErr error
		for _, ip := range valid {
			conn, derr := dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}

	transport := &http.Transport{
		Proxy:                 nil, // 强制禁用环境变量代理，防止绕过 SSRF 校验
		DialContext:           dialContext,
		DisableCompression:    true, // 手动受控解压，防御 zip bomb
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > safehttp.DefaultMaxRedirects {
				return safehttp.ErrTooManyRedirects
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("%w: redirect to %s", safehttp.ErrInvalidScheme, scheme)
			}
			if herr := checkHost(req.URL.Hostname()); herr != nil {
				return herr
			}
			// 继承自定义 UA 与 Accept-Encoding
			req.Header.Set("User-Agent", selectUA(opts.UAMode))
			req.Header.Set("Accept-Encoding", "gzip, deflate, identity")
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return FetchResult{}, fmt.Errorf("build request: %w", sanitizeFetchErr(err))
	}
	req.Header.Set("User-Agent", selectUA(opts.UAMode))
	req.Header.Set("Accept-Encoding", "gzip, deflate, identity")
	if strings.TrimSpace(opts.ETag) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(opts.ETag))
	}

	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, sanitizeFetchErr(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return FetchResult{
			NotModified: true,
			ETag:        resp.Header.Get("ETag"),
		}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return FetchResult{}, fmt.Errorf("远端返回 HTTP %d", resp.StatusCode)
	}

	// 原始传输层先做上限保护，再对解压后字节做上限保护（防 zip bomb）
	rawLimited := io.LimitReader(resp.Body, maxBytes+1)
	var reader io.Reader = rawLimited
	ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch ce {
	case "", "identity":
	case "gzip":
		gz, gerr := gzip.NewReader(rawLimited)
		if gerr != nil {
			return FetchResult{}, fmt.Errorf("gzip 解压失败: %v", gerr)
		}
		defer gz.Close()
		reader = io.LimitReader(gz, maxBytes+1)
	case "deflate":
		// C23：同时兼容 RFC 1950 zlib 封装的 deflate 与 RFC 1951 原始 deflate
		br := bufio.NewReader(rawLimited)
		hdr, perr := br.Peek(2)
		if perr == nil && isZlibHeader(hdr[0], hdr[1]) {
			zr, zerr := zlib.NewReader(br)
			if zerr != nil {
				return FetchResult{}, fmt.Errorf("deflate(zlib) 解压失败: %v", zerr)
			}
			defer zr.Close()
			reader = io.LimitReader(zr, maxBytes+1)
		} else {
			fr := flate.NewReader(br)
			defer fr.Close()
			reader = io.LimitReader(fr, maxBytes+1)
		}
	default:
		return FetchResult{}, fmt.Errorf("不支持的内容编码: %s", ce)
	}

	body, err := io.ReadAll(reader)
	if err != nil {
		return FetchResult{}, fmt.Errorf("读取响应失败: %v", sanitizeFetchErr(err))
	}
	if int64(len(body)) > maxBytes {
		return FetchResult{}, fmt.Errorf("%w: 响应体积超过上限 %d 字节", ErrBodyTooLarge, maxBytes)
	}

	return FetchResult{
		Body: body,
		ETag: resp.Header.Get("ETag"),
	}, nil
}

func isZlibHeader(cmf, flg byte) bool {
	if (cmf & 0x0f) != 8 {
		return false
	}
	if (cmf >> 4) > 7 {
		return false
	}
	return (int(cmf)*256+int(flg))%31 == 0
}

func selectUA(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "clash") {
		return UserAgentClash
	}
	return UserAgentDefault
}

// sanitizeFetchErr 清理错误中的 URL 路径/查询串/token，保证不会泄露敏感信息。
func sanitizeFetchErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, safehttp.ErrBlockedAddress) || errors.Is(err, ErrBlockedHost) {
		return fmt.Errorf("%w: 目标地址被安全策略拒绝（禁止访问内网、本机或元数据地址）", safehttp.ErrBlockedAddress)
	}
	if errors.Is(err, safehttp.ErrTooManyRedirects) {
		return fmt.Errorf("%w: 重定向次数超过上限", safehttp.ErrTooManyRedirects)
	}
	if errors.Is(err, safehttp.ErrInvalidScheme) {
		return fmt.Errorf("%w: 仅支持 http/https 协议", safehttp.ErrInvalidScheme)
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return fmt.Errorf("%s: %s", ue.Op, logx.SanitizeError("", ue.Err.Error(), 256))
	}
	return errors.New(logx.SanitizeError("", err.Error(), 256))
}
