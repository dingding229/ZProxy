package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"zproxy/internal/master/store"
)

func TestBatchNodeMetricsWEB08(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "1.1.1.1", TokenHash: "tok-hash-1"})
	if err != nil {
		t.Fatalf("create node 1: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n2", Address: "2.2.2.2", TokenHash: "tok-hash-2"})
	if err != nil {
		t.Fatalf("create node 2: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/nodes/metrics?ids=%d,%d&minutes=30", n1.ID, n2.ID), nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("batch metrics = %d %s", rr.Code, rr.Body.String())
	}

	var resp struct {
		Minutes int `json:"minutes"`
		Metrics map[string]struct {
			NodeID  int64 `json:"node_id"`
			Minutes int   `json:"minutes"`
			Points  []any `json:"points"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Minutes != 30 {
		t.Fatalf("expected minutes=30, got %d", resp.Minutes)
	}
	for _, id := range []int64{n1.ID, n2.ID} {
		key := fmt.Sprintf("%d", id)
		item, ok := resp.Metrics[key]
		if !ok {
			t.Fatalf("missing node %s in metrics map: %+v", key, resp.Metrics)
		}
		if item.NodeID != id || item.Minutes != 30 || item.Points == nil {
			t.Fatalf("unexpected item for node %s: %+v", key, item)
		}
	}

	// Invalid ids should return 400
	badReq := httptest.NewRequest(http.MethodGet, "/api/nodes/metrics?ids=abc", nil)
	badReq.AddCookie(cookie)
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ids, got %d", badRR.Code)
	}
}

func TestUserDetailTrafficSummaryWEB10(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	u, err := st.CreateUser(ctx, store.User{
		Name:      "alice-web10",
		UUID:      "u-web10",
		SSKey:     "s-web10",
		SocksUser: "su-web10",
		SocksPass: "sp-web10",
		SubToken:  "sub-web10",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/users/%d", u.ID), nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("get user = %d %s", rr.Code, rr.Body.String())
	}

	var raw map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	for _, field := range []string{"today_up", "today_down", "month_up", "month_down"} {
		if _, ok := raw[field]; !ok {
			t.Fatalf("GET /api/users/{id} missing %q field: %s", field, rr.Body.String())
		}
	}
}
