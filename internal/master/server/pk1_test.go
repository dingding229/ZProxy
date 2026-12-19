package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/plans"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestPK1PlansAPIAndConfigBuild(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "pk1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	_ = writeFileHelper(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+dataDir+"\n"))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	planSvc := plans.NewService(st, log)
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	srv := server.New(&cfg, st, authSvc, h, log, server.WithPlans(planSvc))

	// Login
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	cookie := loginRec.Result().Cookies()[0]

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Setup node, 2 inbounds (both all_users=true), 2 users (uPlan with plan, uLegacy without plan)
	node, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	inb1, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "inb-1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18100,
		SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	_, _ = st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "inb-2", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18101,
		SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)

	rec := doJSON(http.MethodPost, "/api/users", map[string]any{"name": "u-plan"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create u-plan: %d %s", rec.Code, rec.Body.String())
	}
	var uPlan struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &uPlan)

	rec = doJSON(http.MethodPost, "/api/users", map[string]any{"name": "u-legacy"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create u-legacy: %d", rec.Code)
	}
	var uLegacy struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &uLegacy)

	// Create Plan 1 (only inb1, rate_mbps=8 -> 1,000,000 B/s, max_conns=12)
	sns1, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb1.ID})
	rec = doJSON(http.MethodPost, "/api/plans", map[string]any{
		"name": "p1", "quota_bytes": 1048576, "period_kind": "monthly", "reset_day": 0,
		"count_mode": "both", "multiplier": 1.0, "rate_mbps": 8, "max_conns": 12,
		"duration_days": 30, "sub_node_ids": []int64{sns1[0].ID},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan: %d %s", rec.Code, rec.Body.String())
	}
	var p1 struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &p1)

	// Assign Plan 1 to u-plan
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/users/%d/plans", uPlan.ID), map[string]any{"plan_id": p1.ID})
	if rec.Code != http.StatusCreated {
		t.Fatalf("assign plan: %d %s", rec.Code, rec.Body.String())
	}
	var up1 struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &up1)

	// Verify configbuild:
	// - inb1 has ONLY u-plan (with RateUpBps=1000000, MaxConns=12); u-legacy has no plan -> NOT authorized
	// - inb2 has neither u-plan nor u-legacy
	built, err := configbuild.BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	byTag := make(map[string]wire.InboundSpec)
	for _, spec := range built.Inbounds {
		byTag[spec.Tag] = spec
	}
	var foundPlanOn1, foundLegacyOn1, foundPlanOn2, foundLegacyOn2 bool
	for _, c := range byTag["inb-1"].Users {
		if c.ID == uPlan.ID {
			foundPlanOn1 = true
			if c.RateUpBps != 1000000 || c.RateDownBps != 1000000 || c.MaxConns != 12 {
				t.Fatalf("unexpected u-plan cred limits: %+v", c)
			}
		}
		if c.ID == uLegacy.ID {
			foundLegacyOn1 = true
		}
	}
	for _, c := range byTag["inb-2"].Users {
		if c.ID == uPlan.ID {
			foundPlanOn2 = true
		}
		if c.ID == uLegacy.ID {
			foundLegacyOn2 = true
		}
	}
	if !foundPlanOn1 || foundLegacyOn1 || foundPlanOn2 || foundLegacyOn2 {
		t.Fatalf("unexpected access matrix: p1=%v l1=%v p2=%v l2=%v", foundPlanOn1, foundLegacyOn1, foundPlanOn2, foundLegacyOn2)
	}

	// Verify user list & detail include plans summaries
	rec = doJSON(http.MethodGet, fmt.Sprintf("/api/users/%d", uPlan.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get user detail: %d", rec.Code)
	}
	var uDetail struct {
		Plans []store.UserPlanSummary `json:"plans"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &uDetail)
	if len(uDetail.Plans) != 1 || uDetail.Plans[0].PlanName != "p1" {
		t.Fatalf("expected 1 plan summary in user detail, got %+v", uDetail.Plans)
	}

	// Sync plan template update (rate_mbps=16 -> 2,000,000 B/s)
	rec = doJSON(http.MethodPut, fmt.Sprintf("/api/plans/%d", p1.ID), map[string]any{"rate_mbps": 16})
	if rec.Code != http.StatusOK {
		t.Fatalf("update plan: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/plans/%d/sync", p1.ID), map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("sync plan: %d %s", rec.Code, rec.Body.String())
	}
	built2, _ := configbuild.BuildForNode(ctx, st, node.ID)
	for _, spec := range built2.Inbounds {
		if spec.Tag == "inb-1" {
			for _, c := range spec.Users {
				if c.ID == uPlan.ID && c.RateUpBps != 2000000 {
					t.Fatalf("expected synced rate 2000000, got %d", c.RateUpBps)
				}
			}
		}
	}

	// Disable -> events recorded; enable -> active again
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/user-plans/%d/disable", up1.ID), map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodGet, fmt.Sprintf("/api/events?type=%s&user_id=%d", store.EventPlanStatusChanged, uPlan.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list events: %d %s", rec.Code, rec.Body.String())
	}
	var evResp struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Total < 1 {
		t.Fatalf("expected >=1 status_changed event")
	}

	// Delete plan while in use -> 409 plan_in_use
	rec = doJSON(http.MethodDelete, fmt.Sprintf("/api/plans/%d", p1.ID), nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 plan_in_use, got %d %s", rec.Code, rec.Body.String())
	}
}
