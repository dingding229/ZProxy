package iplist

import (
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

	"zproxy/internal/master/ipgeo"
)

const (
	FetchTimeout = 30 * time.Second
	MaxRedirects = 3
)

// RedactURL 去除 URL 中的查询串、用户信息与 fragment，用于日志与错误展示。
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

// ValidateFetchURL 校验外部订阅 URL 语法与协议（仅允许 http / https）。
func ValidateFetchURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("订阅链接不能为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("订阅链接格式无效: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("订阅链接仅支持 http 或 https")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("订阅链接缺少主机名")
	}
	return u, nil
}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	v4CompatV6Prefix     = netip.MustParsePrefix("::/96")
	teredoPrefix         = netip.MustParsePrefix("2001::/32")
)

// isBlockedFetchIP 拒绝回环、私网、链路本地、多播、未指定、保留地址，以及内嵌私网 IPv4 的 IPv6 过渡地址。
func isBlockedFetchIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
		return true
	}
	if ipgeo.IsPrivateIP(ip) {
		return true
	}
	if ip.Is6() {
		if nat64LocalPrefix.Contains(ip) {
			return true
		}
		b := ip.As16()
		if nat64WellKnownPrefix.Contains(ip) || v4CompatV6Prefix.Contains(ip) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if isBlockedFetchIP(embedded) {
				return true
			}
		}
		if sixToFourPrefix.Contains(ip) {
			embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if isBlockedFetchIP(embedded) {
				return true
			}
		}
		if teredoPrefix.Contains(ip) {
			embedded := netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff})
			if isBlockedFetchIP(embedded) {
				return true
			}
		}
	}
	return false
}

// Fetcher 执行防 SSRF 的外部名单拉取（连接期校验对端 IP，防 DNS rebinding）。
type Fetcher struct {
	Timeout         time.Duration
	MaxBytes        int64
	MaxRedirects    int
	AllowPrivateIPs bool // 仅用于本地测试（如 httptest），生产环境始终为 false
}

// DefaultFetcher 返回生产配置的防 SSRF 拉取器。
func DefaultFetcher() *Fetcher {
	return &Fetcher{
		Timeout:      FetchTimeout,
		MaxBytes:     MaxFetchBytes,
		MaxRedirects: MaxRedirects,
	}
}

// Fetch 下载外部 URL 正文，返回不超过 MaxBytes 的原始字节。
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	if f == nil {
		f = DefaultFetcher()
	}
	if _, err := ValidateFetchURL(rawURL); err != nil {
		return nil, err
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = FetchTimeout
	}
	maxBytes := f.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxFetchBytes
	}
	maxRedirects := f.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = MaxRedirects
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy:                 nil, // 禁止走环境代理绕过连接期 IP 校验
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			return f.safeDialContext(dialCtx, dialer, network, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("重定向次数超过上限 (%d)", maxRedirects)
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return errors.New("重定向目标协议不受支持")
			}
			if strings.TrimSpace(req.URL.Hostname()) == "" {
				return errors.New("重定向目标缺少主机名")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", RedactURL(rawURL), err)
	}
	req.Header.Set("User-Agent", "ZProxy-IPList/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取 %s 失败: %s", RedactURL(rawURL), redactErrorText(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("拉取 %s 返回状态码 %d", RedactURL(rawURL), resp.StatusCode)
	}

	lr := &io.LimitedReader{R: resp.Body, N: maxBytes + 1}
	body, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %s", RedactURL(rawURL), redactErrorText(err))
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("订阅内容超过大小上限 (%d MiB)", maxBytes/(1<<20))
	}
	return body, nil
}

func (f *Fetcher) safeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address: %w", err)
	}

	var ips []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else {
		resolved, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if rerr != nil {
			return nil, fmt.Errorf("DNS 解析失败: %w", rerr)
		}
		if len(resolved) == 0 {
			return nil, errors.New("DNS 未返回可用 IP")
		}
		ips = make([]netip.Addr, 0, len(resolved))
		for _, r := range resolved {
			ips = append(ips, r.Unmap())
		}
	}

	if !f.AllowPrivateIPs {
		for _, ip := range ips {
			if isBlockedFetchIP(ip) {
				return nil, fmt.Errorf("拒绝连接非公网目标地址 %s", ip.String())
			}
		}
	}

	// 直接连已校验的字面量 IP，杜绝 DNS rebinding
	var lastErr error
	for _, ip := range ips {
		conn, cerr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if cerr == nil {
			return conn, nil
		}
		lastErr = cerr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("无法连接目标地址")
}

// redactErrorText 避免 http.Client 返回的 *url.Error 泄漏查询串或用户信息。
func redactErrorText(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Err != nil {
			return ue.Err.Error()
		}
		return RedactURL(ue.URL)
	}
	return err.Error()
}
