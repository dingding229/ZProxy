package client

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultPublicIPTraceURL = "https://cloudflare.com/cdn-cgi/trace"
	publicIPProbeTimeout    = 5 * time.Second
	publicIPProbeInterval   = 30 * time.Minute
)

type publicIPCache struct {
	mu   sync.RWMutex
	ipv4 string
	ipv6 string
}

func (p *publicIPCache) set(v4, v6 string) {
	p.mu.Lock()
	if v4 != "" {
		p.ipv4 = v4
	}
	if v6 != "" {
		p.ipv6 = v6
	}
	p.mu.Unlock()
}

func (p *publicIPCache) get() (string, string) {
	p.mu.RLock()
	v4, v6 := p.ipv4, p.ipv6
	p.mu.RUnlock()
	return v4, v6
}

// isValidPublicUnicastIP 判断地址是否为合法的全局单播公网地址（排除回环、私网、链路本地、组播与未指定地址）。
func isValidPublicUnicastIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	return true
}

func probePublicIP(ctx context.Context, traceURL, network string) string {
	pctx, cancel := context.WithTimeout(ctx, publicIPProbeTimeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: publicIPProbeTimeout}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{Transport: tr, Timeout: publicIPProbeTimeout}
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "zproxy-agent")
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 4096))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ip=") {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return ""
			}
			addr = addr.Unmap()
			if !isValidPublicUnicastIP(addr) {
				return ""
			}
			if network == "tcp4" && !addr.Is4() {
				return ""
			}
			if network == "tcp6" && !addr.Is6() {
				return ""
			}
			return addr.String()
		}
	}
	return ""
}

func (c *Client) runPublicIPProber(ctx context.Context) {
	probeOnce := func() {
		var wg sync.WaitGroup
		var v4, v6 string
		wg.Add(2)
		go func() {
			defer wg.Done()
			v4 = probePublicIP(ctx, defaultPublicIPTraceURL, "tcp4")
		}()
		go func() {
			defer wg.Done()
			v6 = probePublicIP(ctx, defaultPublicIPTraceURL, "tcp6")
		}()
		wg.Wait()
		if v4 != "" || v6 != "" {
			c.publicIP.set(v4, v6)
			c.log.Debug("probed public ip", "ipv4", v4, "ipv6", v6)
		}
	}

	probeOnce()
	ticker := time.NewTicker(publicIPProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeOnce()
		}
	}
}
