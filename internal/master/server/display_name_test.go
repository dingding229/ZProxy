package server_test

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestDisplayNameRuneLimits(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookies := loginV9BCAdmin(t, srv)
	cert, key := makeTestWildcardCertPEM(t, []string{"example.com"})
	for _, tc := range []struct {
		label  string
		create string
		edit   string
		char   string
		body   map[string]any
	}{
		{"plan", "/api/plans", "/api/plans", "套", map[string]any{}},
		{"upload", "/api/certificates/upload", "/api/certificates", "证", map[string]any{"cert_pem": cert, "key_pem": key}},
		{"selfsigned", "/api/certificates/selfsigned", "/api/certificates", "签", map[string]any{"domains": []string{"example.com"}}},
		{"dns", "/api/dns-credentials", "/api/dns-credentials", "域", map[string]any{"token": rand.Text()}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			check := func(method, path string, body map[string]any, name string, want int) int64 {
				t.Helper()
				body["name"] = name
				rr := doV9BCJSONReq(t, srv, cookies, method, path, body)
				if rr.Code != want {
					t.Fatalf("%s %s: status %d, want %d", method, path, rr.Code, want)
				}
				if want == http.StatusBadRequest {
					if !strings.Contains(rr.Body.String(), "1-64 chars") {
						t.Fatal("expected name length validation error")
					}
					return 0
				}
				var got struct {
					ID   int64  `json:"id"`
					Name string `json:"name"`
				}
				if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || got.ID <= 0 || got.Name != name {
					t.Fatalf("%s %s: expected intact 64-character name", method, path)
				}
				return got.ID
			}
			name := strings.Repeat(tc.char, 64)
			check(http.MethodPost, tc.create, tc.body, name+"长", http.StatusBadRequest)
			id := check(http.MethodPost, tc.create, tc.body, name, http.StatusCreated)
			path := fmt.Sprintf("%s/%d", tc.edit, id)
			renamed := strings.Repeat(tc.char, 63) + "新"
			check(http.MethodPut, path, map[string]any{}, renamed, http.StatusOK)
			check(http.MethodPut, path, map[string]any{}, renamed+"长", http.StatusBadRequest)
		})
	}

	// 仅验证 ACME 入口：合法名称应通过并进入下一步域名校验，不发起外部签发。
	t.Run("acme", func(t *testing.T) {
		for size, msg := range map[int]string{64: "domains must not be empty", 65: "1-64 chars"} {
			rr := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/certificates/acme", map[string]any{
				"name": strings.Repeat("证", size),
			})
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), msg) {
				t.Fatalf("ACME: %d characters, expected validation error %q", size, msg)
			}
		}
	})
}
