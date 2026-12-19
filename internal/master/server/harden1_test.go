package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func TestHarden1LoginAuditBounds(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	setup, setupStore, _ := newUnregisteredTestServer(t)
	for _, tc := range []struct {
		path    string
		handler http.Handler
		store   *store.Store
		action  string
	}{
		{"/api/auth/login", srv.Handler(), st, "auth.login_failed"},
		{"/api/auth/setup", setup.Handler(), setupStore, "auth.setup_failed"},
		{"/api/portal/auth/login", srv.Handler(), st, "portal.login_failed"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			post := func(username string) {
				t.Helper()
				body := map[string]string{"username": username, "password": "Demo-invalid"}
				if tc.action == "auth.setup_failed" {
					body["setup_key"] = "Demo-invalid"
				}
				var buf bytes.Buffer
				if err := json.NewEncoder(&buf).Encode(body); err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(http.MethodPost, tc.path, &buf)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("User-Agent", strings.Repeat("示", 512))
				r.RemoteAddr = "192.0.2.7:12345"
				w := httptest.NewRecorder()
				tc.handler.ServeHTTP(w, r)
				if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), username) {
					t.Fatalf("expected generic unauthorized response, status %d", w.Code)
				}
			}
			name := strings.Repeat("a", auth.MaxAdminUsernameBytes)
			if tc.action == "portal.login_failed" {
				name = strings.Repeat("示", 96)
			} else {
				for range 6 {
					post(name + "a")
				}
			}
			post(name)
			rows, err := tc.store.ListAuditLogs(t.Context(), 20, 0)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, row := range rows {
				if row.Action != tc.action {
					continue
				}
				count++
				var detail struct {
					UA string `json:"user_agent"`
				}
				if err := json.Unmarshal([]byte(row.DetailJSON), &detail); err != nil {
					t.Fatal(err)
				}
				want := []rune(name)
				if detail.UA != strings.Repeat("示", 256) || row.Target != string(want[:min(len(want), 64)]) || strings.TrimPrefix(row.Actor, "portal:") != row.Target {
					t.Fatal("failure audit did not bound username and user agent")
				}
			}
			if count != 1 {
				t.Fatalf("expected just the normal failure audit, got %d", count)
			}
		})
	}
}
