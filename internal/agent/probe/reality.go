package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"zproxy/internal/wire"
)

const (
	realityMaxConcurrency   = 8
	realityMaxTargets       = 32
	realityDefaultTimeout   = 20 * time.Second
	realityPerTargetTimeout = 5 * time.Second
	realityHTTPTimeout      = 3 * time.Second
	realityMaxCertNames     = 10
)

// RealityOptions 允许测试注入自定义 RootCAs、超时和目标拨号。
type RealityOptions struct {
	RootCAs          *x509.CertPool
	PerTargetTimeout time.Duration
	HTTPTimeout      time.Duration
}

// RunReality 执行一次 E5 REALITY 伪装目标批量检测。
func RunReality(ctx context.Context, req wire.ProbeRun, outbound wire.OutboundSpec, opts ...RealityOptions) wire.ProbeRunResp {
	var opt RealityOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	perTargetTimeout := opt.PerTargetTimeout
	if perTargetTimeout <= 0 {
		perTargetTimeout = realityPerTargetTimeout
	}
	httpTimeout := opt.HTTPTimeout
	if httpTimeout <= 0 {
		httpTimeout = realityHTTPTimeout
	}

	totalTimeout := time.Duration(req.TimeoutSec) * time.Second
	if totalTimeout <= 0 {
		totalTimeout = realityDefaultTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	targets := req.Targets
	if len(targets) > realityMaxTargets {
		targets = targets[:realityMaxTargets]
	}

	results := make([]wire.RealityCheck, len(targets))
	sem := make(chan struct{}, realityMaxConcurrency)
	var wg sync.WaitGroup

	for i, raw := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-reqCtx.Done():
				host, port := parseRealityTarget(target)
				results[idx] = wire.RealityCheck{
					Target: net.JoinHostPort(host, port),
					Error:  "timeout",
				}
				return
			}
			results[idx] = checkRealityTarget(reqCtx, target, outbound, opt.RootCAs, perTargetTimeout, httpTimeout)
		}(i, raw)
	}
	wg.Wait()

	return wire.ProbeRunResp{
		Kind:    wire.ProbeKindRealityDest,
		Reality: results,
	}
}

func parseRealityTarget(raw string) (host, port string) {
	s := strings.TrimSpace(raw)
	if h, p, err := net.SplitHostPort(s); err == nil {
		return strings.TrimSpace(h), strings.TrimSpace(p)
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return s, "443"
}

func checkRealityTarget(
	reqCtx context.Context,
	raw string,
	outbound wire.OutboundSpec,
	rootCAs *x509.CertPool,
	perTargetTimeout time.Duration,
	httpTimeout time.Duration,
) wire.RealityCheck {
	host, port := parseRealityTarget(raw)
	normalized := net.JoinHostPort(host, port)
	res := wire.RealityCheck{
		Target: normalized,
	}
	if host == "" || port == "" {
		res.Error = "dns"
		return res
	}

	tctx, cancel := context.WithTimeout(reqCtx, perTargetTimeout)
	defer cancel()

	// 1. 解析 DNS（遵守 OutboundSpec.DisableIPv6）。
	ip, err := resolveHost(tctx, host, outbound)
	if err != nil {
		res.Error = classifyError(err, false)
		return res
	}
	res.IP = ip.String()

	// 2. TCP 建连。
	start := time.Now()
	var d net.Dialer
	tcpConn, err := d.DialContext(tctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		res.Error = classifyError(err, false)
		return res
	}

	// 3. TLS 握手：仅 TLS 1.3、仅 X25519、ALPN h2/http1.1、正常校验证书。
	tlsCfg := &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{"h2", "http/1.1"},
		RootCAs:          rootCAs,
	}
	tlsConn := tls.Client(tcpConn, tlsCfg)

	if err := tlsConn.HandshakeContext(tctx); err != nil {
		latencyMs := int(time.Since(start).Milliseconds())
		if latencyMs < 0 {
			latencyMs = 0
		}
		if isCertVerifyError(err) {
			state := tlsConn.ConnectionState()
			res.TLS13 = state.Version == tls.VersionTLS13
			res.X25519 = state.Version == tls.VersionTLS13
			res.H2 = state.NegotiatedProtocol == "h2"
			res.CertMatch = false
			res.LatencyMs = latencyMs
			fillCertInfo(&res, state.PeerCertificates)
			res.Suitable = false
			_ = tlsConn.Close()
			return res
		}
		res.Error = classifyError(err, true)
		_ = tlsConn.Close()
		return res
	}

	latencyMs := int(time.Since(start).Milliseconds())
	if latencyMs < 0 {
		latencyMs = 0
	}
	state := tlsConn.ConnectionState()
	res.TLS13 = state.Version == tls.VersionTLS13
	res.X25519 = state.Version == tls.VersionTLS13
	res.H2 = state.NegotiatedProtocol == "h2"
	res.CertMatch = true
	res.LatencyMs = latencyMs
	fillCertInfo(&res, state.PeerCertificates)
	res.Suitable = res.TLS13 && res.H2 && res.X25519 && res.CertMatch && res.Error == ""

	// 4. 在同一个 TLS 连接上发 GET /，检查 3xx 跳转 Location。
	res.Redirect = fetchRedirectOnConn(reqCtx, tlsConn, host, port, httpTimeout)
	_ = tlsConn.Close()
	return res
}

func fillCertInfo(res *wire.RealityCheck, certs []*x509.Certificate) {
	if len(certs) == 0 {
		return
	}
	leaf := certs[0]
	if len(leaf.DNSNames) > 0 {
		n := len(leaf.DNSNames)
		if n > realityMaxCertNames {
			n = realityMaxCertNames
		}
		res.CertNames = append([]string(nil), leaf.DNSNames[:n]...)
	}
	if leaf.Issuer.CommonName != "" {
		res.Issuer = leaf.Issuer.CommonName
	} else if len(leaf.Issuer.Organization) > 0 {
		res.Issuer = leaf.Issuer.Organization[0]
	} else {
		res.Issuer = leaf.Issuer.String()
	}
}

func fetchRedirectOnConn(parent context.Context, tlsConn *tls.Conn, host, port string, timeout time.Duration) string {
	hctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	var used bool
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if used {
				return nil, errors.New("probe: connection already used")
			}
			used = true
			return tlsConn, nil
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqHost := host
	if port != "" && port != "443" {
		reqHost = net.JoinHostPort(host, port)
	}
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, "https://"+reqHost+"/", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.Header.Get("Location")
	}
	return ""
}
