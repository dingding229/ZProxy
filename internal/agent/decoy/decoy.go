// Package decoy 提供 Reality「偷自己」模式所需的本机回环 TLS 1.3 + H2 诱饵站点。
package decoy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CertPair 表示一对用于诱饵站点的证书与私钥 PEM。
type CertPair struct {
	CertPEM string
	KeyPEM  string
}

type parsedCert struct {
	tlsCert tls.Certificate
	leaf    *x509.Certificate
}

// Manager 管理单一共享的回环 HTTPS 诱饵站点（127.0.0.1 随机端口），
// 支持按 SNI 动态选择证书、热更新证书表，以及无「偷自己」入站时自动关闭释放端口与协程。
type Manager struct {
	log *slog.Logger

	mu     sync.RWMutex
	certs  []parsedCert
	server *http.Server
	ln     net.Listener
	addr   string
	done   chan struct{}
}

func NewManager(log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{log: log}
}

// Addr 返回当前诱饵站点监听地址（127.0.0.1:<port>）；未运行时返回空串。
func (m *Manager) Addr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.addr
}

// Sync 同步需要托管的证书列表：
//   - pairs 为空时关闭正在运行的诱饵站点，返回 ""；
//   - pairs 非空时解析全部证书并热替换；若站点尚未启动则在 127.0.0.1:0 启动，返回监听地址。
func (m *Manager) Sync(pairs []CertPair) (string, error) {
	if len(pairs) == 0 {
		m.Close()
		return "", nil
	}

	parsed := make([]parsedCert, 0, len(pairs))
	seen := make(map[string]struct{}, len(pairs))
	for i, p := range pairs {
		cPEM := strings.TrimSpace(p.CertPEM)
		kPEM := strings.TrimSpace(p.KeyPEM)
		if cPEM == "" || kPEM == "" {
			continue
		}
		if _, dup := seen[cPEM]; dup {
			continue
		}
		tc, err := tls.X509KeyPair([]byte(cPEM), []byte(kPEM))
		if err != nil {
			return "", fmt.Errorf("decoy: parse cert[%d]: %w", i, err)
		}
		var leaf *x509.Certificate
		if len(tc.Certificate) > 0 {
			leaf, _ = x509.ParseCertificate(tc.Certificate[0])
			tc.Leaf = leaf
		}
		seen[cPEM] = struct{}{}
		parsed = append(parsed, parsedCert{tlsCert: tc, leaf: leaf})
	}
	if len(parsed) == 0 {
		m.Close()
		return "", nil
	}

	m.mu.Lock()
	m.certs = parsed
	if m.server != nil && m.addr != "" {
		addr := m.addr
		m.mu.Unlock()
		return addr, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		m.mu.Unlock()
		return "", fmt.Errorf("decoy: listen loopback: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		MaxVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: m.getCertificate,
	}
	tlsLn := tls.NewListener(ln, tlsCfg)

	srv := &http.Server{
		Handler:           newDecoyHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         tlsCfg,
	}
	done := make(chan struct{})
	m.ln = tlsLn
	m.server = srv
	m.addr = ln.Addr().String()
	m.done = done
	addr := m.addr
	m.mu.Unlock()

	go func() {
		defer close(done)
		if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.log.Warn("decoy server exited unexpectedly", "addr", addr, "err", err)
		}
	}()

	m.log.Info("started local decoy site for reality self-steal", "addr", addr, "certs", len(parsed))
	return addr, nil
}

// Close 关闭诱饵站点并等待服务协程退出。
func (m *Manager) Close() {
	m.mu.Lock()
	srv := m.server
	ln := m.ln
	done := m.done
	addr := m.addr
	m.server = nil
	m.ln = nil
	m.addr = ""
	m.done = nil
	m.certs = nil
	m.mu.Unlock()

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

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.certs) == 0 {
		return nil, errors.New("decoy: no certificates loaded")
	}
	sni := strings.TrimSpace(hello.ServerName)
	if sni != "" {
		for i := range m.certs {
			if m.certs[i].leaf != nil && m.certs[i].leaf.VerifyHostname(sni) == nil {
				return &m.certs[i].tlsCert, nil
			}
		}
	}
	return &m.certs[0].tlsCert, nil
}

const decoyIndexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Personal Notes &amp; Archive</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 680px; margin: 4rem auto; padding: 0 1.25rem; line-height: 1.65; color: #1f2937; background: #f9fafb; }
  @media (prefers-color-scheme: dark) { body { color: #e5e7eb; background: #111827; } a { color: #93c5fd; } .meta { color: #9ca3af; } }
  h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
  .meta { color: #6b7280; font-size: 0.9rem; margin-bottom: 2rem; }
  article { margin-bottom: 1.75rem; }
  h2 { font-size: 1.1rem; margin: 0 0 0.35rem; }
  p { margin: 0; }
</style>
</head>
<body>
  <header>
    <h1>Field Notes</h1>
    <p class="meta">Occasional essays on typography, systems, and photography.</p>
  </header>
  <main>
    <article>
      <h2>Morning Light in Kyoto</h2>
      <p>Walking along the canal before sunrise offers a quiet study in muted reflections and cedar grain.</p>
    </article>
    <article>
      <h2>On Keeping Small Tools Simple</h2>
      <p>The most durable utilities do one clear job, document their assumptions, and stay out of the way.</p>
    </article>
  </main>
</body>
</html>
`

const decoyNotFoundHTML = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>404 Not Found</title></head>
<body><h1>404 Not Found</h1><p>The requested resource could not be found on this server.</p></body>
</html>
`

func newDecoyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.26.2")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(decoyIndexHTML))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(decoyNotFoundHTML))
	})
}
