package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestF4IPGeoAPIUnavailableAndLimits(t *testing.T) {
	// 无数据时初始化服务：不应崩溃，lookup 应返回 503 ipgeo_unavailable，info 正常返回署名信息
	srv, _, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body string
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. GET /api/ipgeo/info 正常返回许可证与署名信息
	rr := doJSON(http.MethodGet, "/api/ipgeo/info", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "CC BY 4.0") || !strings.Contains(rr.Body.String(), "Apache-2.0") {
		t.Fatalf("GET /api/ipgeo/info: %d %s", rr.Code, rr.Body.String())
	}

	// 2. 数据未加载时 POST /api/ipgeo/lookup 返回 503 ipgeo_unavailable
	rr = doJSON(http.MethodPost, "/api/ipgeo/lookup", map[string]any{"ips": []string{"8.8.8.8"}})
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "ipgeo_unavailable") {
		t.Fatalf("expected 503 ipgeo_unavailable, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 超过 500 个 IP 返回 400
	tooMany := make([]string, 501)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("1.1.%d.%d", i/256, i%256)
	}
	rr = doJSON(http.MethodPost, "/api/ipgeo/lookup", map[string]any{"ips": tooMany})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 501 IPs, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. 设置项 ipgeo_auto_update 读写
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"ipgeo_auto_update": true})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ipgeo_auto_update":true`) {
		t.Fatalf("PUT /api/settings ipgeo_auto_update: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, "/api/ipgeo/info", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"auto_update":true`) {
		t.Fatalf("GET /api/ipgeo/info auto_update: %d %s", rr.Code, rr.Body.String())
	}
}
