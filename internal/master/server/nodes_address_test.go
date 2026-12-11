package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func loginTestAdmin(t *testing.T, srv *server.Server) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	return rr.Result().Cookies()
}

func TestNodeAddressValidationAPI(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookies := loginTestAdmin(t, srv)

	postNode := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	putNode := func(id int64, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/nodes/%d", id), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	assertErrCode := func(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, wantCode string) {
		t.Helper()
		if rr.Code != wantStatus {
			t.Fatalf("expected HTTP %d, got %d: %s", wantStatus, rr.Code, rr.Body.String())
		}
		var resp struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal error body: %v (%s)", err, rr.Body.String())
		}
		if resp.Error.Code != wantCode {
			t.Fatalf("expected error code %q, got %q (%s)", wantCode, resp.Error.Code, rr.Body.String())
		}
	}

	// 1. 创建节点时传入非法地址（含协议 / 带端口 / 下划线 / 非法 IPv4）返回 400 invalid_address
	for _, bad := range []string{"https://a.example.com", "1.2.3.4:443", "a_b.example.com", "999.1.2.3", "-bad-host"} {
		rr := postNode(fmt.Sprintf(`{"name":"bad-node","address":%q}`, bad))
		assertErrCode(t, rr, http.StatusBadRequest, "invalid_address")
	}

	// 1b. 单标签 RFC 1123 主机名（如 Docker 服务名）允许创建
	rrDocker := postNode(`{"name":"docker-node","address":"zproxy-dev-agent"}`)
	if rrDocker.Code != http.StatusCreated {
		t.Fatalf("create docker service hostname node failed: %d %s", rrDocker.Code, rrDocker.Body.String())
	}

	// 2. 合法域名创建成功
	rr := postNode(`{"name":"tokyo-1","address":"tyo1.example.com"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create valid node failed: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.Node.ID <= 0 {
		t.Fatalf("parse created node: %v %s", err, rr.Body.String())
	}
	nodeID := created.Node.ID

	// 3. 更新节点时非法 address 返回 400 invalid_address
	rr = putNode(nodeID, `{"address":"bad host!"}`)
	assertErrCode(t, rr, http.StatusBadRequest, "invalid_address")

	// 4. 更新节点时非法 relay_address 返回 400 invalid_address
	rr = putNode(nodeID, `{"relay_address":"not_a_host"}`)
	assertErrCode(t, rr, http.StatusBadRequest, "invalid_address")

	// 5. 更新节点为合法 IPv6 + 合法中继 IPv4 成功
	rr = putNode(nodeID, `{"address":"2001:db8::10","relay_address":"10.10.0.1"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("update valid addresses failed: %d %s", rr.Code, rr.Body.String())
	}

	// 6. 清空 relay_address 允许通过
	rr = putNode(nodeID, `{"relay_address":""}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear relay_address failed: %d %s", rr.Code, rr.Body.String())
	}
}

func TestWithRealIPCloudflareAndDockerChain(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "auto-tp.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	// 不手填任何 trusted_proxies，仅依赖默认开启的 trusted_proxies_auto + 自动识别到的 Docker 子网
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = t.TempDir()
	cfg.TrustedProxies = nil
	cfg.TrustedProxiesAuto = true
	cfg.SetDetectedDockerSubnets([]netip.Prefix{
		netip.MustParsePrefix("192.168.144.0/20"),
		netip.MustParsePrefix("172.18.0.0/16"),
	})

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	srv := server.New(&cfg, st, authSvc, h, log)

	probeLoginIP := func(t *testing.T, remoteAddr, xff string) (string, []*http.Cookie) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
		}
		cookies := rr.Result().Cookies()

		sessReq := httptest.NewRequest(http.MethodGet, "/api/auth/sessions", nil)
		for _, c := range cookies {
			sessReq.AddCookie(c)
		}
		sessRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(sessRR, sessReq)
		if sessRR.Code != http.StatusOK {
			t.Fatalf("get sessions failed: %d %s", sessRR.Code, sessRR.Body.String())
		}
		var resp struct {
			Sessions []struct {
				IP      string `json:"ip"`
				Current bool   `json:"current"`
			} `json:"sessions"`
		}
		if err := json.Unmarshal(sessRR.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal sessions: %v", err)
		}
		for _, s := range resp.Sessions {
			if s.Current {
				return s.IP, cookies
			}
		}
		t.Fatalf("no current session found in %s", sessRR.Body.String())
		return "", nil
	}

	// 0. SEC-01：默认关闭 Cloudflare 回源信任，仅信任回环/容器网桥 → 停在 Cloudflare 边缘 IP 104.16.132.229
	got, cookies := probeLoginIP(t, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1")
	if got != "104.16.132.229" {
		t.Fatalf("auto mode without cloudflare (loopback nginx): got %q, want 104.16.132.229", got)
	}
	// 开启 Cloudflare 回源信任开关后，Cloudflare → 宿主机反代 → 容器 Nginx(127.0.0.1) → 主控
	enableCF := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"trusted_proxies_cloudflare":true}`))
	enableCF.Header.Set("Content-Type", "application/json")
	enableCF.Header.Set("X-ZProxy-Request", "1")
	for _, c := range cookies {
		enableCF.AddCookie(c)
	}
	enableCFRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enableCFRR, enableCF)
	if enableCFRR.Code != http.StatusOK {
		t.Fatalf("enable trusted_proxies_cloudflare failed: %d %s", enableCFRR.Code, enableCFRR.Body.String())
	}

	// 1. auto + cloudflare 模式：Cloudflare → 宿主机反代 → 容器 Nginx(127.0.0.1) → 主控
	got, cookies = probeLoginIP(t, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1")
	if got != "203.0.113.42" {
		t.Fatalf("auto+cloudflare mode (loopback nginx): got %q, want 203.0.113.42", got)
	}
	// 2. 直连来源为自动识别的 Docker 网关 192.168.144.1 时同样取到真实客户端 IP
	if got, _ := probeLoginIP(t, "192.168.144.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "203.0.113.42" {
		t.Fatalf("auto mode (docker gateway): got %q, want 203.0.113.42", got)
	}
	// 3. IPv6 Cloudflare 边缘节点 + 172.18.0.0/16 容器网段
	if got, _ := probeLoginIP(t, "127.0.0.1:54321", "198.51.100.88, 2400:cb00::1234, 172.18.0.1"); got != "198.51.100.88" {
		t.Fatalf("auto mode (ipv6 cf edge): got %q, want 198.51.100.88", got)
	}

	// 4. 热更新关闭 trusted_proxies_auto（无需重启立即生效）→ 停在 Docker 网关 192.168.144.1
	putReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"trusted_proxies_auto":false}`))
	putReq.Header.Set("Content-Type", "application/json")
	putReq.Header.Set("X-ZProxy-Request", "1")
	for _, c := range cookies {
		putReq.AddCookie(c)
	}
	putRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRR, putReq)
	if putRR.Code != http.StatusOK {
		t.Fatalf("disable trusted_proxies_auto failed: %d %s", putRR.Code, putRR.Body.String())
	}
	if got, _ := probeLoginIP(t, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "192.168.144.1" {
		t.Fatalf("after hot-disable auto: got %q, want 192.168.144.1", got)
	}

	// 5. 热更新仅手填 Docker 网段（auto 与 cloudflare 均关闭）→ 停在 CF 边缘
	putReq2 := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"trusted_proxies":["192.168.144.0/20"],"trusted_proxies_cloudflare":false}`))
	putReq2.Header.Set("Content-Type", "application/json")
	putReq2.Header.Set("X-ZProxy-Request", "1")
	for _, c := range cookies {
		putReq2.AddCookie(c)
	}
	putRR2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRR2, putReq2)
	if putRR2.Code != http.StatusOK {
		t.Fatalf("put manual docker cidr failed: %d %s", putRR2.Code, putRR2.Body.String())
	}
	if got, _ := probeLoginIP(t, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "104.16.132.229" {
		t.Fatalf("manual docker-only: got %q, want 104.16.132.229", got)
	}
}
