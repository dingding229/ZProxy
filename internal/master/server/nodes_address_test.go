package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zproxy/internal/master/server"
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
	dockerCIDRs := []string{"172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8"}
	cfCIDRs := []string{"173.245.48.0/20", "104.16.0.0/13", "2400:cb00::/32"}
	both := append(append([]string{}, dockerCIDRs...), cfCIDRs...)

	// 模拟登录请求，通过审计日志记录的 IP 验证 withRealIP 的解析结果
	probeLoginIP := func(t *testing.T, trusted []string, remoteAddr, xff string) string {
		t.Helper()
		srv, _, _ := newTestServer(t, trusted)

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

		// 从当前会话接口读取该登录会话记录到的 IP
		sessReq := httptest.NewRequest(http.MethodGet, "/api/auth/sessions", nil)
		for _, c := range rr.Result().Cookies() {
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
				return s.IP
			}
		}
		t.Fatalf("no current session found in %s", sessRR.Body.String())
		return ""
	}

	// 1. Cloudflare → 宿主机反代 → 容器 Nginx(127.0.0.1) → 主控，XFF: 客户端, CF边缘, Docker网关
	if got := probeLoginIP(t, both, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "203.0.113.42" {
		t.Fatalf("both trusted (loopback nginx): got %q, want 203.0.113.42", got)
	}
	// 2. 直连来源为 Docker 网关 192.168.144.1 时同样取到真实客户端 IP
	if got := probeLoginIP(t, both, "192.168.144.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "203.0.113.42" {
		t.Fatalf("both trusted (docker gateway): got %q, want 203.0.113.42", got)
	}
	// 3. IPv6 Cloudflare 边缘节点
	if got := probeLoginIP(t, both, "127.0.0.1:54321", "198.51.100.88, 2400:cb00::1234, 172.18.0.1"); got != "198.51.100.88" {
		t.Fatalf("both trusted (ipv6 cf edge): got %q, want 198.51.100.88", got)
	}
	// 4. 仅信任 Docker 网段时停在 CF 边缘
	if got := probeLoginIP(t, dockerCIDRs, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "104.16.132.229" {
		t.Fatalf("docker-only trusted: got %q, want 104.16.132.229", got)
	}
	// 5. 未配置 trusted_proxies 时，容器 Nginx(127.0.0.1) 回环受信任，但 Docker 网关不可信，停在 192.168.144.1
	if got := probeLoginIP(t, nil, "127.0.0.1:54321", "203.0.113.42, 104.16.132.229, 192.168.144.1"); got != "192.168.144.1" {
		t.Fatalf("empty trusted_proxies: got %q, want 192.168.144.1", got)
	}
}
