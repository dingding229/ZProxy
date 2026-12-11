package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"zproxy/internal/master/auth"
)

const fake404HTMLTemplate = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>404 · 页面不存在</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230e131b'/%3E%3Cpath d='M4 17h5l3-8 5 14 3-6h8' fill='none' stroke='%2338bdf8' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
  <style>
    :root { --bg:#080b10; --grid:rgba(56,189,248,.06); --card:#0e131b; --border:#1d2735; --text:#e2e8f0; --muted:#8b9bb4; --accent:#38bdf8; }
    @media (prefers-color-scheme: light) {
      :root { --bg:#f1f4f8; --grid:rgba(2,132,199,.07); --card:#ffffff; --border:#d8e1ec; --text:#0f172a; --muted:#52627a; --accent:#0284c7; }
    }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; background:var(--bg); background-image:radial-gradient(var(--grid) 1px, transparent 1px); background-size:24px 24px; color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei","Noto Sans CJK SC",sans-serif; }
    .card { width:100%; max-width:420px; padding:36px 28px; text-align:center; background:var(--card); border:1px solid var(--border); border-radius:12px; }
    .mark { width:40px; height:40px; margin:0 auto 16px; border-radius:10px; display:flex; align-items:center; justify-content:center; border:1px solid var(--border); color:var(--accent); }
    .code { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-variant-numeric:tabular-nums; font-size:52px; font-weight:700; line-height:1.1; letter-spacing:2px; }
    .msg { margin:12px 0 24px; font-size:14px; color:var(--muted); }
    .link { display:inline-block; padding:8px 16px; border:1px solid var(--border); border-radius:8px; color:var(--accent); text-decoration:none; font-size:13px; }
    .link:hover { border-color:var(--accent); }
  </style>
</head>
<body>
  <main class="card">
    <div class="mark" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h4l3-7 4 14 3-7h6"/></svg>
    </div>
    <div class="code">404</div>
    <p class="msg">页面不存在或无法访问</p>
    <a class="link" href="%ZP_BASE%">← 返回首页</a>
  </main>
</body>
</html>
`

const fallbackStatusPageHTMLTemplate = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>服务器状态</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230e131b'/%3E%3Cpath d='M4 17h5l3-8 5 14 3-6h8' fill='none' stroke='%2338bdf8' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
  <style>
    body { margin:0; padding:32px; background:#080b10; color:#e2e8f0; font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif; }
    h1 { font-size:20px; margin:0 0 8px; }
    pre { background:#0e131b; border:1px solid #1d2735; border-radius:8px; padding:16px; overflow:auto; font-size:13px; }
  </style>
</head>
<body>
  <h1 id="t">服务器状态</h1>
  <pre id="out">加载中...</pre>
  <script>
    fetch('%ZP_BASE%status.json').then(r => r.json()).then(d => {
      document.getElementById('t').textContent = d.title || '服务器状态';
      document.getElementById('out').textContent = JSON.stringify(d, null, 2);
    }).catch(() => { document.getElementById('out').textContent = '数据获取失败'; });
  </script>
</body>
</html>
`

func (s *Server) baseHref() string {
	if s.cfg == nil || s.cfg.BasePath == "" || s.cfg.BasePath == "/" {
		return "/"
	}
	return "/" + strings.Trim(s.cfg.BasePath, "/") + "/"
}

func (s *Server) webDir() string {
	if s.cfg != nil && strings.TrimSpace(s.cfg.WebDir) != "" {
		return strings.TrimSpace(s.cfg.WebDir)
	}
	return "/usr/share/zproxy/web"
}

// writeFake404 输出与状态页同风格的中文 404 HTML 页面（无 JSON、无本程序特有响应头）。
func (s *Server) writeFake404(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(strings.ReplaceAll(fake404HTMLTemplate, "%ZP_BASE%", s.baseHref())))
}

func injectZProxyAppMeta(doc, appKind, prefix string) string {
	if appKind == "" || prefix == "" || prefix == "/" {
		return doc
	}
	tag := fmt.Sprintf(`<meta name="zproxy-app" content="%s" data-prefix="%s">`,
		html.EscapeString(appKind),
		html.EscapeString(prefix),
	)
	lower := strings.ToLower(doc)
	if idx := strings.Index(lower, "</head>"); idx >= 0 {
		return doc[:idx] + "  " + tag + "\n" + doc[idx:]
	}
	if idx := strings.Index(lower, "<head>"); idx >= 0 {
		pos := idx + len("<head>")
		return doc[:pos] + "\n  " + tag + doc[pos:]
	}
	return tag + "\n" + doc
}

func (s *Server) serveWebHTMLFile(w http.ResponseWriter, filename string) bool {
	return s.serveWebHTMLFileWithMeta(w, filename, "", "")
}

func (s *Server) serveWebHTMLFileWithMeta(w http.ResponseWriter, filename, appKind, prefix string) bool {
	dir := s.webDir()
	b, err := os.ReadFile(filepath.Join(dir, filename))
	if err != nil {
		return false
	}
	rendered := strings.ReplaceAll(string(b), "%ZP_BASE%", s.baseHref())
	rendered = injectZProxyAppMeta(rendered, appKind, prefix)
	sum := sha256.Sum256([]byte(rendered))
	etag := `W/"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rendered))
	return true
}

func (s *Server) serveSPAIndexHTML(w http.ResponseWriter, reqPath string) bool {
	pp := s.PortalPath()
	ap := s.AdminPath()
	var appKind, prefix string
	if pp != "/" && matchPathPrefix(reqPath, pp) {
		appKind = "portal"
		prefix = pp
	} else if ap != "/" && matchPathPrefix(reqPath, ap) {
		appKind = "admin"
		prefix = ap
	}
	return s.serveWebHTMLFileWithMeta(w, "index.html", appKind, prefix)
}

func (s *Server) serveStatusPageHTML(w http.ResponseWriter, _ *http.Request) {
	if s.serveWebHTMLFile(w, "status.html") {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(strings.ReplaceAll(fallbackStatusPageHTMLTemplate, "%ZP_BASE%", s.baseHref())))
}

func matchPathPrefix(p, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return false
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// handleFallbackRoute 分发非 API / 非订阅 / 非下载路由：
// - 启用状态页时：/ 和 /index.html 返回 status.html；admin_path 与 portal_path 下返回主面板 index.html；其余返回伪装 404。
// - 关闭状态页时：若 webDir/index.html 存在则对非 /api 路径返回 SPA index.html（兼容 nginx 统一代理），否则返回标准 JSON 404。
func (s *Server) handleFallbackRoute(w http.ResponseWriter, r *http.Request) {
	p := path.Clean(r.URL.Path)
	if !s.StatusPageEnabled() {
		if r.Method == http.MethodGet && !strings.HasPrefix(p, "/api/") && p != "/api" &&
			!strings.HasPrefix(p, "/sub/") && !strings.HasPrefix(p, "/dl/") &&
			!strings.HasPrefix(p, "/assets/") && p != "/ws" {
			if s.serveSPAIndexHTML(w, p) {
				return
			}
		}
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeFake404(w, r)
		return
	}
	if p == "/" || p == "/index.html" {
		s.serveStatusPageHTML(w, r)
		return
	}
	ap := s.AdminPath()
	pp := s.PortalPath()
	if matchPathPrefix(p, ap) || matchPathPrefix(p, pp) {
		if s.serveSPAIndexHTML(w, p) {
			return
		}
		s.writeFake404(w, r)
		return
	}
	s.writeFake404(w, r)
}

// isValidAgentWSRequest 在状态页启用时校验 /api/agent/ws 请求是否为携带有效节点令牌的 WebSocket 升级请求；
// 普通浏览器探测或无效令牌直接返回伪装 404，不暴露 WebSocket 端点存在。
func (s *Server) isValidAgentWSRequest(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(rawAuth) < 8 || !strings.EqualFold(rawAuth[:7], "Bearer ") {
		return false
	}
	tok := strings.TrimSpace(rawAuth[7:])
	if tok == "" || s.store == nil {
		return false
	}
	gotHash := auth.HashToken(tok)
	node, err := s.store.GetNodeByTokenHash(r.Context(), gotHash)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(node.TokenHash), []byte(gotHash)) == 1 && node.Enabled
}
