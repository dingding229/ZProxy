// Package server 是主控的 HTTP 层：管理 API、Agent WebSocket、订阅、安装包下载、前端静态文件。
//
// 路由约定（均相对 config.BasePath）：
//
//	/api/auth/*      管理员登录（无需会话）
//	/api/*           管理 API（需会话，JSON）
//	/api/agent/ws    Agent 长连接（节点令牌）
//	/sub/{token}     订阅输出（订阅令牌）
//	/dl/*            Agent 安装脚本与二进制
//	/*               前端 SPA（未命中的路径回退 index.html）
//
// API 统一返回 JSON；错误格式：{"error": {"code": "...", "message": "..."}}。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
	"zproxy/web"
)

type Server struct {
	cfg     *config.Config
	store   *store.Store
	auth    *auth.Service
	hub     *hub.Hub
	webFS   fs.FS
	log     *slog.Logger
	handler http.Handler
	http    *http.Server
}

type Option func(*Server)

// WithWebFS 注入前端静态文件系统（用于测试）。
func WithWebFS(dist fs.FS) Option {
	return func(s *Server) {
		if dist != nil {
			s.webFS = dist
		}
	}
}

func New(cfg *config.Config, st *store.Store, authSvc *auth.Service, h *hub.Hub, log *slog.Logger, opts ...Option) *Server {
	s := &Server{
		cfg:   cfg,
		store: st,
		auth:  authSvc,
		hub:   h,
		webFS: web.Dist(),
		log:   log,
	}
	for _, opt := range opts {
		opt(s)
	}
	s.handler = s.routes()
	s.http = &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return s
}

// Handler 返回完整的 HTTP 处理器（用于测试）。
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// 认证
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)
	mux.HandleFunc("PUT /api/auth/password", s.handleChangePassword)
	mux.HandleFunc("GET /api/auth/sessions", s.handleListSessions)
	mux.HandleFunc("DELETE /api/auth/sessions/{id}", s.handleRevokeSession)
	mux.HandleFunc("POST /api/auth/sessions/revoke-others", s.handleRevokeOtherSessions)

	// 节点
	mux.HandleFunc("GET /api/nodes", s.handleListNodes)
	mux.HandleFunc("POST /api/nodes", s.handleCreateNode)               // 返回一次性明文令牌与安装命令
	mux.HandleFunc("GET /api/nodes/{id}", s.handleGetNode)
	mux.HandleFunc("PUT /api/nodes/{id}", s.handleUpdateNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", s.handleDeleteNode)
	mux.HandleFunc("POST /api/nodes/{id}/token", s.handleResetNodeToken) // 重置节点令牌
	mux.HandleFunc("GET /api/nodes/{id}/status", s.handleNodeStatus)     // 最近心跳与 config.result
	mux.HandleFunc("GET /api/nodes/{id}/metrics", s.handleNodeMetrics)   // 最近 60 分钟心跳指标
	mux.HandleFunc("POST /api/nodes/{id}/resync", s.handleResyncNode)    // 手动重新下发配置
	mux.HandleFunc("GET /api/nodes/{id}/conns", s.handleNodeConns)       // conn.list
	mux.HandleFunc("POST /api/nodes/{id}/conns/kill", s.handleNodeConnsKill)
	mux.HandleFunc("POST /api/nodes/{id}/upgrade", s.todo)
	mux.HandleFunc("GET /api/nodes/{id}/logs/ws", s.todo) // 浏览器 WS，转发 logs.tail

	// 入站
	mux.HandleFunc("GET /api/inbounds", s.handleListAllInbounds)
	mux.HandleFunc("GET /api/nodes/{id}/inbounds", s.handleListNodeInbounds)
	mux.HandleFunc("POST /api/nodes/{id}/inbounds", s.handleCreateInbound)
	mux.HandleFunc("GET /api/inbounds/{id}", s.handleGetInbound)
	mux.HandleFunc("PUT /api/inbounds/{id}", s.handleUpdateInbound)
	mux.HandleFunc("DELETE /api/inbounds/{id}", s.handleDeleteInbound)
	mux.HandleFunc("POST /api/inbounds/reality-keypair", s.handleRealityKeypair) // 生成 x25519 密钥对

	// 用户
	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("POST /api/users", s.handleCreateUser)
	mux.HandleFunc("GET /api/users/{id}", s.handleGetUser)
	mux.HandleFunc("PUT /api/users/{id}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.handleDeleteUser)
	mux.HandleFunc("POST /api/users/{id}/reset-credentials", s.handleResetUserCredentials)
	mux.HandleFunc("POST /api/users/{id}/reset-sub-token", s.handleResetUserSubToken)

	// 统计 / 日志 / 设置
	mux.HandleFunc("GET /api/conns", s.handleListAllConns)
	mux.HandleFunc("GET /api/stats/overview", s.handleStatsOverview)
	mux.HandleFunc("GET /api/stats/traffic", s.handleStatsTraffic) // ?user_id=&node_id=&inbound_id=&group_by=&from=&to=&granularity=hour|day
	mux.HandleFunc("GET /api/audit-logs", s.handleListAuditLogs)
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)

	// Agent / 订阅 / 下载
	mux.HandleFunc("GET "+wire.AgentWSPath, func(w http.ResponseWriter, r *http.Request) {
		s.hub.ServeWS(w, r, clientIPString(r))
	})
	mux.HandleFunc("GET /sub/{token}", s.todo)
	mux.HandleFunc("GET /dl/", s.todo)

	// 健康检查
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// 前端
	mux.Handle("/", spaHandler(s.webFS, s.cfg.BasePath))

	var h http.Handler = mux
	h = s.withAPIGuard(h)
	h = s.withRealIP(h)
	if s.cfg.BasePath != "/" {
		stripped := http.StripPrefix(s.cfg.BasePath, h)
		base := s.cfg.BasePath
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == base {
				http.Redirect(w, r, base+"/", http.StatusMovedPermanently)
				return
			}
			stripped.ServeHTTP(w, r)
		})
	}
	return h
}

// todo 是尚未实现的接口占位。
func (s *Server) todo(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotImplemented, "not_implemented", r.Method+" "+r.URL.Path)
}

func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.log.Info("http listening", "addr", ln.Addr().String(), "base_path", s.cfg.BasePath)
	errc := make(chan error, 1)
	go func() { errc <- s.http.Serve(ln) }()
	select {
	case <-ctx.Done():
		s.hub.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.http.Shutdown(shutCtx)
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// ---------- 真实 IP ----------

type ctxKey int

const ctxClientIP ctxKey = iota

// withRealIP 仅当直连来源在 trusted_proxies 中时才采信 X-Real-IP / X-Forwarded-For（取最右侧不可信地址）。
func (s *Server) withRealIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := remoteAddr(r)
		if ip.IsValid() && s.cfg.IsTrustedProxy(ip) {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				parts := strings.Split(xff, ",")
				for i := len(parts) - 1; i >= 0; i-- {
					a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
					if err != nil {
						break
					}
					ip = a
					if !s.cfg.IsTrustedProxy(a) {
						break
					}
				}
			} else if xr := r.Header.Get("X-Real-IP"); xr != "" {
				if a, err := netip.ParseAddr(strings.TrimSpace(xr)); err == nil {
					ip = a
				}
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxClientIP, ip.Unmap())))
	})
}

func remoteAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// ClientIP 返回经过可信反代修正后的客户端 IP。
func ClientIP(r *http.Request) netip.Addr {
	ip, _ := r.Context().Value(ctxClientIP).(netip.Addr)
	return ip
}

func clientIPString(r *http.Request) string {
	ip := ClientIP(r)
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// ---------- 响应 ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, errCode, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]string{"code": errCode, "message": msg}})
}

// ---------- 前端 ----------

func spaHandler(dist fs.FS, basePath string) http.Handler {
	files := http.FileServerFS(dist)
	baseHref := strings.TrimRight(basePath, "/") + "/"

	var (
		indexOnce sync.Once
		indexBody []byte
		indexOK   bool
	)
	loadIndex := func() ([]byte, bool) {
		indexOnce.Do(func() {
			raw, err := fs.ReadFile(dist, "index.html")
			if err != nil {
				return
			}
			indexBody = []byte(strings.ReplaceAll(string(raw), "%ZP_BASE%", baseHref))
			indexOK = true
		})
		return indexBody, indexOK
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" && p != "index.html" {
			if st, err := fs.Stat(dist, p); err == nil && !st.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}
		body, ok := loadIndex()
		if !ok {
			http.Error(w, "frontend not built", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}
