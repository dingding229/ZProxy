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
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newTestServerWithIPGeo(t *testing.T, geo *ipgeo.Service) (*server.Server, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "nr1-srv.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, err := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := writeFileHelper(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+t.TempDir()+"\n")); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	t.Cleanup(h.Close)
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))

	var opts []server.Option
	if geo != nil {
		opts = append(opts, server.WithIPGeo(geo))
	}
	srv := server.New(&cfg, st, authSvc, h, log, opts...)
	return srv, st
}

func TestNR1NodeRegionOverrideValidationAutoRenameAndRollback(t *testing.T) {
	geoSvc := ipgeo.NewStaticService(map[string]ipgeo.LookupResult{
		"45.76.100.10": {Country: "荷兰", CountryCode: "NL"},
	})
	srv, st := newTestServerWithIPGeo(t, geoSvc)
	ctx := context.Background()
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. Create validation: invalid country_code -> 400 invalid_country_code
	for _, bad := range []string{"J", "JPN", "12", "J1", "日本"} {
		rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{
			"name":         "BadNode",
			"address":      "45.76.100.10",
			"country_code": bad,
		})
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"invalid_country_code"`) {
			t.Fatalf("expected 400 invalid_country_code for %q, got %d %s", bad, rr.Code, rr.Body.String())
		}
	}

	// 2. Create node with empty country_code (auto -> NL from static ipgeo)
	rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{
		"name":    "Demo JP",
		"address": "45.76.100.10",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		Node struct {
			ID                   int64  `json:"id"`
			CountryCode          string `json:"country_code"`
			EffectiveCountryCode string `json:"effective_country_code"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createResp)
	nodeID := createResp.Node.ID
	if createResp.Node.CountryCode != "" || createResp.Node.EffectiveCountryCode != "NL" {
		t.Fatalf("unexpected initial region: %+v", createResp.Node)
	}

	// 3. Create 2 auto-named Snell inbounds + 1 custom-named Snell inbound
	createSnell := func(start, end int, name string) int64 {
		body := map[string]any{
			"protocol": wire.ProtoSnell,
			"port":     0,
			"settings": map[string]any{
				"version":          6,
				"mode":             "default",
				"port_range_start": start,
				"port_range_end":   end,
			},
		}
		if name != "" {
			body["name"] = name
		}
		res := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), body)
		if res.Code != http.StatusCreated {
			t.Fatalf("create snell: %d %s", res.Code, res.Body.String())
		}
		var out struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		}
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		return out.ID
	}

	ib1ID := createSnell(30000, 30005, "")
	ib2ID := createSnell(30010, 30015, "")
	ib3ID := createSnell(30020, 30025, "我的自定义专线")

	ib1, _ := st.GetInbound(ctx, ib1ID)
	ib2, _ := st.GetInbound(ctx, ib2ID)
	ib3, _ := st.GetInbound(ctx, ib3ID)
	if ib1.Name != "🇳🇱 Demo JP | Snell" || ib2.Name != "🇳🇱 Demo JP | Snell 2" || ib3.Name != "我的自定义专线" {
		t.Fatalf("unexpected initial inbound names: %q, %q, %q", ib1.Name, ib2.Name, ib3.Name)
	}

	// 4. Update node with invalid country_code -> 400
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", nodeID), map[string]any{"country_code": "INVALID"})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"invalid_country_code"`) {
		t.Fatalf("expected 400 invalid_country_code on PUT, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. Set country_code = "jp" (lowercase accepted, stored as "JP") -> auto inbounds follow to 🇯🇵, custom unchanged
	beforeNode, _ := st.GetNode(ctx, nodeID)
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", nodeID), map[string]any{"country_code": "jp"})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT country_code=jp failed: %d %s", rr.Code, rr.Body.String())
	}
	var updDTO struct {
		CountryCode          string `json:"country_code"`
		EffectiveCountryCode string `json:"effective_country_code"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &updDTO)
	if updDTO.CountryCode != "JP" || updDTO.EffectiveCountryCode != "JP" {
		t.Fatalf("unexpected updated DTO region: %+v", updDTO)
	}

	afterNode, _ := st.GetNode(ctx, nodeID)
	if afterNode.Revision <= beforeNode.Revision {
		t.Fatalf("expected node revision bump after inbound auto-rename: before=%d after=%d", beforeNode.Revision, afterNode.Revision)
	}

	ib1, _ = st.GetInbound(ctx, ib1ID)
	ib2, _ = st.GetInbound(ctx, ib2ID)
	ib3, _ = st.GetInbound(ctx, ib3ID)
	if ib1.Name != "🇯🇵 Demo JP | Snell" || ib2.Name != "🇯🇵 Demo JP | Snell 2" || ib3.Name != "我的自定义专线" {
		t.Fatalf("unexpected inbound names after JP override: %q, %q, %q", ib1.Name, ib2.Name, ib3.Name)
	}

	// 6. Verify V9D config_history rollback restores country_code="" AND auto-renames inbounds back to 🇳🇱
	histList, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(nodeID, 10),
		Limit:      5,
	})
	if err != nil || len(histList) == 0 {
		t.Fatalf("ListConfigHistory node: %v len=%d", err, len(histList))
	}
	latestHistID := histList[0].ID
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", latestHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback node region failed: %d %s", rr.Code, rr.Body.String())
	}

	ib1, _ = st.GetInbound(ctx, ib1ID)
	ib2, _ = st.GetInbound(ctx, ib2ID)
	ib3, _ = st.GetInbound(ctx, ib3ID)
	if ib1.Name != "🇳🇱 Demo JP | Snell" || ib2.Name != "🇳🇱 Demo JP | Snell 2" || ib3.Name != "我的自定义专线" {
		t.Fatalf("unexpected inbound names after rollback: %q, %q, %q", ib1.Name, ib2.Name, ib3.Name)
	}

	// 7. Set to SG then clear to "" -> recovers auto NL; also rename node -> auto inbounds follow
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", nodeID), map[string]any{"country_code": "SG"})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT SG failed: %d %s", rr.Code, rr.Body.String())
	}
	ib1, _ = st.GetInbound(ctx, ib1ID)
	if ib1.Name != "🇸🇬 Demo JP | Snell" {
		t.Fatalf("expected SG flag, got %q", ib1.Name)
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", nodeID), map[string]any{"country_code": "", "name": "Demo NL"})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT clear region + rename failed: %d %s", rr.Code, rr.Body.String())
	}
	ib1, _ = st.GetInbound(ctx, ib1ID)
	ib2, _ = st.GetInbound(ctx, ib2ID)
	ib3, _ = st.GetInbound(ctx, ib3ID)
	if ib1.Name != "🇳🇱 Demo NL | Snell" || ib2.Name != "🇳🇱 Demo NL | Snell 2" || ib3.Name != "我的自定义专线" {
		t.Fatalf("unexpected names after clear+rename: %q, %q, %q", ib1.Name, ib2.Name, ib3.Name)
	}
}

func TestNR1ManualRegionWorksWithoutIPGeoOrPublicIP(t *testing.T) {
	// ipgeo = nil (unavailable)
	srv, st := newTestServerWithIPGeo(t, nil)
	ctx := context.Background()
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. Create node with manual country_code="jp" and domain address (no public IP, no ipgeo)
	rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{
		"name":         "Tokyo Domain",
		"address":      "jp.example.com",
		"country_code": "jp",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Node struct {
			ID                   int64  `json:"id"`
			CountryCode          string `json:"country_code"`
			EffectiveCountryCode string `json:"effective_country_code"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if created.Node.CountryCode != "JP" || created.Node.EffectiveCountryCode != "JP" {
		t.Fatalf("expected JP without ipgeo, got %+v", created.Node)
	}

	// 2. Empty-name legacy inbound on manual-region node gets backfilled even when ipgeo is unavailable
	legacyInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: created.Node.ID, Tag: "socks-legacy", Name: "", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	srv.BackfillAllInboundNames(ctx)
	got, _ := st.GetInbound(ctx, legacyInb.ID)
	if got.Name != "🇯🇵 Tokyo Domain | Socks5" {
		t.Fatalf("expected backfilled manual-region name, got %q", got.Name)
	}

	// 3. Auto-name inbound without flag ("NoGeo Node | Socks5") gets upgraded when manual region is set later
	autoNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "NoGeo Node", Address: "nogeo.example.com", TokenHash: "hash-nr1-nogeo"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	noFlagInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: autoNode.ID, Tag: "socks-noflag", Name: "NoGeo Node | Socks5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1081, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound noFlagInb: %v", err)
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", autoNode.ID), map[string]any{"country_code": "HK"})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT HK failed: %d %s", rr.Code, rr.Body.String())
	}
	got, _ = st.GetInbound(ctx, noFlagInb.ID)
	if got.Name != "🇭🇰 NoGeo Node | Socks5" {
		t.Fatalf("expected no-flag auto name upgraded to HK flag, got %q", got.Name)
	}
}
