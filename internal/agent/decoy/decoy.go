// Package decoy 提供 Reality「偷自己」模式所需的本机回环诱饵站点，
// 行为向 Caddy v2 默认配置看齐（TLS 1.2/1.3、ALPN h2+http/1.1、会话票据轮换、Server: Caddy），
// 并支持按 SNI 匹配 default / static / proxy 三种内容模式。
package decoy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	ModeDefault = "default"
	ModeStatic  = "static"
	ModeProxy   = "proxy"

	defaultTicketRotateInterval = 12 * time.Hour
	proxyUpstreamTimeout        = 10 * time.Second
)

// caddyDefaultTLS12CipherSuites 与 Caddy v2（modules/caddytls）默认 TLS 1.2 AEAD 套件保持一致。
var caddyDefaultTLS12CipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// SiteConfig 描述单个「偷自己」入站对应的诱饵站点证书与内容配置。
type SiteConfig struct {
	CertPEM     string
	KeyPEM      string
	ServerNames []string
	Mode        string // "" | "default" | "static" | "proxy"
	StaticDir   string // Mode=="static" 时的绝对路径
	Upstream    string // Mode=="proxy" 时的 http(s):// 上游地址
}

type parsedSite struct {
	tlsCert     tls.Certificate
	leaf        *x509.Certificate
	serverNames []string
	mode        string
	staticDir   string
	proxy       *httputil.ReverseProxy
	proxyTrans  *http.Transport
}

// Manager 管理单一共享的回环 HTTPS 诱饵站点（127.0.0.1 随机端口），
// 支持按 SNI 动态选择证书与内容模式、热更新配置不中断现有连接，以及无「偷自己」入站时自动关闭释放资源。
type Manager struct {
	log                  *slog.Logger
	ticketRotateInterval time.Duration

	mu         sync.RWMutex
	sites      []parsedSite
	server     *http.Server
	ln         net.Listener
	addr       string
	done       chan struct{}
	ticketStop chan struct{}
	ticketDone chan struct{}
}

func NewManager(log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		log:                  log,
		ticketRotateInterval: defaultTicketRotateInterval,
	}
}

// ListeningPort 返回诱饵站点当前监听的 TCP 端口（未运行时返回 0）。
func (m *Manager) ListeningPort() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	ln := m.ln
	m.mu.RUnlock()
	if ln == nil {
		return 0
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		return ta.Port
	}
	return 0
}

// Addr 返回当前诱饵站点监听地址（127.0.0.1:<port>）；未运行时返回空串。
func (m *Manager) Addr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.addr
}

// ValidateSite 预校验单个诱饵站点配置（证书/私钥、static_dir 绝对路径、proxy upstream URL），
// 供调用方在批量 Sync 前剔除单个错误配置，避免连带破坏同一节点上其他健康的「偷自己」入站。
func ValidateSite(sc SiteConfig) error {
	cPEM := strings.TrimSpace(sc.CertPEM)
	kPEM := strings.TrimSpace(sc.KeyPEM)
	if cPEM == "" || kPEM == "" {
		return errors.New("decoy: empty cert or key pem")
	}
	if _, err := tls.X509KeyPair([]byte(cPEM), []byte(kPEM)); err != nil {
		return fmt.Errorf("decoy: parse cert: %w", err)
	}
	switch normalizeMode(sc.Mode) {
	case ModeStatic:
		dir := strings.TrimSpace(sc.StaticDir)
		if dir == "" || !filepath.IsAbs(dir) {
			return errors.New("decoy: static_dir must be an absolute path")
		}
	case ModeProxy:
		rawUpstream := strings.TrimSpace(sc.Upstream)
		u, err := url.Parse(rawUpstream)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("decoy: invalid upstream URL %q", rawUpstream)
		}
	}
	return nil
}

// Sync 同步需要托管的站点列表：
//   - sites 为空时关闭正在运行的诱饵站点，返回 ""；
//   - sites 非空时解析全部证书与内容配置并热替换；若站点尚未启动则在 127.0.0.1:0 启动，返回监听地址。
func (m *Manager) Sync(sites []SiteConfig) (string, error) {
	if len(sites) == 0 {
		m.Close()
		return "", nil
	}

	parsed := make([]parsedSite, 0, len(sites))
	for i, sc := range sites {
		cPEM := strings.TrimSpace(sc.CertPEM)
		kPEM := strings.TrimSpace(sc.KeyPEM)
		if cPEM == "" || kPEM == "" {
			continue
		}
		tc, err := tls.X509KeyPair([]byte(cPEM), []byte(kPEM))
		if err != nil {
			closeSiteTransports(parsed)
			return "", fmt.Errorf("decoy: parse cert[%d]: %w", i, err)
		}
		var leaf *x509.Certificate
		if len(tc.Certificate) > 0 {
			leaf, _ = x509.ParseCertificate(tc.Certificate[0])
			tc.Leaf = leaf
		}

		mode := normalizeMode(sc.Mode)
		ps := parsedSite{
			tlsCert:     tc,
			leaf:        leaf,
			serverNames: normalizeServerNames(sc.ServerNames),
			mode:        mode,
		}

		switch mode {
		case ModeStatic:
			dir := strings.TrimSpace(sc.StaticDir)
			if dir == "" || !filepath.IsAbs(dir) {
				closeSiteTransports(parsed)
				return "", fmt.Errorf("decoy: site[%d] static_dir must be an absolute path", i)
			}
			ps.staticDir = filepath.Clean(dir)
		case ModeProxy:
			rp, tr, err := m.buildReverseProxy(strings.TrimSpace(sc.Upstream))
			if err != nil {
				closeSiteTransports(parsed)
				return "", fmt.Errorf("decoy: site[%d] proxy upstream: %w", i, err)
			}
			ps.proxy = rp
			ps.proxyTrans = tr
		}

		parsed = append(parsed, ps)
	}
	if len(parsed) == 0 {
		m.Close()
		return "", nil
	}

	m.mu.Lock()
	oldSites := m.sites
	m.sites = parsed
	if m.server != nil && m.addr != "" {
		addr := m.addr
		m.mu.Unlock()
		closeSiteTransports(oldSites)
		return addr, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		m.sites = oldSites
		m.mu.Unlock()
		closeSiteTransports(parsed)
		return "", fmt.Errorf("decoy: listen loopback: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		CipherSuites:           caddyDefaultTLS12CipherSuites,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: false,
		GetCertificate:         m.getCertificate,
	}
	initKey := randomTicketKey()
	tlsCfg.SetSessionTicketKeys([][32]byte{initKey})

	tlsLn := tls.NewListener(ln, tlsCfg)
	srv := &http.Server{
		Handler:           m.newHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         tlsCfg,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	done := make(chan struct{})
	ticketStop := make(chan struct{})
	ticketDone := make(chan struct{})
	m.ln = tlsLn
	m.server = srv
	m.addr = ln.Addr().String()
	m.done = done
	m.ticketStop = ticketStop
	m.ticketDone = ticketDone
	addr := m.addr
	rotateEvery := m.ticketRotateInterval
	m.mu.Unlock()

	closeSiteTransports(oldSites)

	go m.rotateTicketKeys(tlsCfg, initKey, rotateEvery, ticketStop, ticketDone)

	go func() {
		defer close(done)
		if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.log.Warn("decoy server exited unexpectedly", "addr", addr, "err", err)
		}
	}()

	m.log.Info("started local decoy site for reality self-steal", "addr", addr, "sites", len(parsed))
	return addr, nil
}

// Close 关闭诱饵站点并等待服务协程与票据轮换协程退出。
func (m *Manager) Close() {
	m.mu.Lock()
	srv := m.server
	ln := m.ln
	done := m.done
	ticketStop := m.ticketStop
	ticketDone := m.ticketDone
	addr := m.addr
	oldSites := m.sites
	m.server = nil
	m.ln = nil
	m.addr = ""
	m.done = nil
	m.ticketStop = nil
	m.ticketDone = nil
	m.sites = nil
	m.mu.Unlock()

	closeSiteTransports(oldSites)

	if ticketStop != nil {
		close(ticketStop)
	}
	if ticketDone != nil {
		<-ticketDone
	}
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv.Shutdown(ctx)
	cancel()
	if ln != nil {
		_ = ln.Close()
	}
	if done != nil {
		<-done
	}
	m.log.Info("stopped local decoy site", "addr", addr)
}

func (m *Manager) rotateTicketKeys(tlsCfg *tls.Config, prev [32]byte, interval time.Duration, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	if interval <= 0 {
		interval = defaultTicketRotateInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			next := randomTicketKey()
			tlsCfg.SetSessionTicketKeys([][32]byte{next, prev})
			prev = next
		}
	}
}

func randomTicketKey() [32]byte {
	var key [32]byte
	_, _ = rand.Read(key[:])
	return key
}

func closeSiteTransports(sites []parsedSite) {
	for i := range sites {
		if sites[i].proxyTrans != nil {
			sites[i].proxyTrans.CloseIdleConnections()
		}
	}
}

func normalizeMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ModeStatic:
		return ModeStatic
	case ModeProxy:
		return ModeProxy
	default:
		return ModeDefault
	}
}

func normalizeServerNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

func (m *Manager) matchSite(host string) (parsedSite, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.sites) == 0 {
		return parsedSite{}, false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "" {
		// 1. 优先精确匹配显式声明的 ServerNames
		for i := range m.sites {
			for _, sn := range m.sites[i].serverNames {
				if sn == h {
					return m.sites[i], true
				}
			}
		}
		// 2. 其次按证书 SAN 匹配（含通配符）
		for i := range m.sites {
			if m.sites[i].leaf != nil && m.sites[i].leaf.VerifyHostname(h) == nil {
				return m.sites[i], true
			}
		}
	}
	return m.sites[0], true
}

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	site, ok := m.matchSite(hello.ServerName)
	if !ok {
		return nil, errors.New("decoy: no certificates loaded")
	}
	cert := site.tlsCert
	return &cert, nil
}

func (m *Manager) newHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := ""
		if r.TLS != nil && r.TLS.ServerName != "" {
			host = r.TLS.ServerName
		} else {
			host = stripHostPort(r.Host)
		}
		site, ok := m.matchSite(host)
		if !ok {
			writeCaddyEmpty(w, http.StatusOK)
			return
		}
		switch site.mode {
		case ModeStatic:
			m.serveStatic(w, r, site.staticDir)
		case ModeProxy:
			if site.proxy == nil {
				writeCaddyEmpty(w, http.StatusBadGateway)
				return
			}
			site.proxy.ServeHTTP(w, r)
		default:
			// Caddy v2 未配置站点的默认行为：Server: Caddy + 200 OK 空响应体（不发 Alt-Svc）。
			writeCaddyEmpty(w, http.StatusOK)
		}
	})
}

func stripHostPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.Trim(hostport, "[]")
}

// writeCaddyEmpty 输出 Caddy v2 默认风格的无响应体状态（默认空站点 200 及无 handle_errors 时的 404/405/502）。
func writeCaddyEmpty(w http.ResponseWriter, status int) {
	h := w.Header()
	h.Del("Content-Type")
	h.Del("X-Content-Type-Options")
	h.Del("Alt-Svc")
	h.Set("Server", "Caddy")
	h.Set("Content-Length", "0")
	w.WriteHeader(status)
}

func (m *Manager) serveStatic(w http.ResponseWriter, r *http.Request, staticDir string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeCaddyEmpty(w, http.StatusMethodNotAllowed)
		return
	}

	rawPath := r.URL.Path
	if rawPath == "" {
		rawPath = "/"
	}
	if hasUnsafePath(rawPath) {
		writeCaddyEmpty(w, http.StatusNotFound)
		return
	}

	cleaned := path.Clean(rawPath)
	rel := strings.TrimPrefix(cleaned, "/")
	if hasUnsafePath(rel) {
		writeCaddyEmpty(w, http.StatusNotFound)
		return
	}

	root, err := os.OpenRoot(staticDir)
	if err != nil {
		m.log.Debug("decoy static open root failed", "dir", staticDir, "err", err)
		writeCaddyEmpty(w, http.StatusNotFound)
		return
	}
	defer root.Close()

	targetRel := rel
	if targetRel == "" || targetRel == "." {
		targetRel = "index.html"
	} else {
		st, err := root.Stat(targetRel)
		if err != nil {
			writeCaddyEmpty(w, http.StatusNotFound)
			return
		}
		if st.IsDir() {
			indexRel := path.Join(targetRel, "index.html")
			ist, ierr := root.Stat(indexRel)
			if ierr != nil || !ist.Mode().IsRegular() {
				// 关闭目录列表：目录无 index.html 返回 Caddy 风格 404。
				writeCaddyEmpty(w, http.StatusNotFound)
				return
			}
			if !strings.HasSuffix(rawPath, "/") {
				w.Header().Set("Server", "Caddy")
				w.Header().Set("Location", cleaned+"/")
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusMovedPermanently)
				return
			}
			targetRel = indexRel
		}
	}

	f, err := root.Open(targetRel)
	if err != nil {
		writeCaddyEmpty(w, http.StatusNotFound)
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeCaddyEmpty(w, http.StatusNotFound)
		return
	}

	w.Header().Set("Server", "Caddy")
	w.Header().Set("Etag", fmt.Sprintf("\"%x-%x\"", st.ModTime().Unix(), st.Size()))
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

func hasUnsafePath(p string) bool {
	if strings.ContainsRune(p, 0) || strings.Contains(p, "\\") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (m *Manager) buildReverseProxy(rawUpstream string) (*httputil.ReverseProxy, *http.Transport, error) {
	u, err := url.Parse(rawUpstream)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, nil, fmt.Errorf("invalid upstream URL %q", rawUpstream)
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: proxyUpstreamTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	rp := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// 使用 Rewrite 且不调用 SetXForwarded，确保不附加 X-Forwarded-* / Via。
			pr.SetURL(u)
			pr.Out.Host = u.Host
			for _, hdr := range []string{
				"X-Forwarded-For",
				"X-Forwarded-Host",
				"X-Forwarded-Proto",
				"Forwarded",
				"Via",
				"X-Real-Ip",
			} {
				pr.Out.Header.Del(hdr)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Set("Server", "Caddy")
			resp.Header.Del("Alt-Svc")
			resp.Header.Del("Via")
			resp.Header.Del("X-Powered-By")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			m.log.Debug("decoy proxy upstream failed", "upstream", u.Host, "err", err)
			writeCaddyEmpty(w, http.StatusBadGateway)
		},
	}
	return rp, tr, nil
}
