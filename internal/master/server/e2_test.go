package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xraygeo "github.com/xtls/xray-core/common/geodata"
	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/core/router"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newE2TestServer(t *testing.T, warpBaseURL string) (*server.Server, *store.Store, *hub.Hub, *routing.CryptoManager, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfgPath := filepath.Join(tmpDir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+tmpDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mk := make([]byte, 32)
	_, _ = rand.Read(mk)
	rc := routing.NewCryptoManager(st, tmpDir, log)
	rc.SetMasterKey(mk)
	geoSvc := routing.NewGeoService(st, filepath.Join(tmpDir, "geodata"), log, nil)
	warpClient := &routing.WarpClient{BaseURL: warpBaseURL}

	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log, hub.WithOutboundDecryptor(rc))
	t.Cleanup(func() { h.Close() })

	srv := server.New(&cfg, st, authSvc, h, log,
		server.WithRoutingCrypto(rc),
		server.WithGeoService(geoSvc),
		server.WithWarpClient(warpClient),
	)

	loginBody := `{"username":"admin","password":"adminpass"}`
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie")
	}
	return srv, st, h, rc, sessionCookie
}

func doJSON(t *testing.T, srv *server.Server, cookie *http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if body != nil || method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestE2_CryptoRoundTripAndKeyMismatch(t *testing.T) {
	ctx := context.Background()
	_, st, _, rc, _ := newE2TestServer(t, "")

	rawWG, _ := json.Marshal(map[string]any{
		"secret_key":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"peer_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		"endpoint":        "162.159.192.1:2408",
		"address":         []string{"172.16.0.2/32"},
	})
	enc, err := rc.EncryptOutboundSettings(wire.OutboundTypeWireGuard, rawWG)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if strings.Contains(enc, "AAAAAAAAAAA") {
		t.Fatalf("secret_key was not encrypted: %s", enc)
	}

	ob, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "wg-1",
		Type:         wire.OutboundTypeWireGuard,
		SettingsJSON: enc,
	})
	if err != nil {
		t.Fatal(err)
	}

	dec, err := rc.DecryptOutboundSettings(wire.OutboundTypeWireGuard, ob.SettingsJSON)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !strings.Contains(string(dec), "AAAAAAAAAAA") {
		t.Fatalf("decrypted settings missing secret_key: %s", dec)
	}

	masked := string(routing.MaskOutboundSettings(wire.OutboundTypeWireGuard, ob.SettingsJSON))
	if !strings.Contains(masked, `"has_secret_key":true`) || strings.Contains(masked, "enc:v1:") {
		t.Fatalf("unexpected masked output: %s", masked)
	}

	// Key mismatch marks needs_reentry=1
	wrongKey := make([]byte, 32)
	wrongKey[0] = 99
	rcWrong := routing.NewCryptoManager(st, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rcWrong.SetMasterKey(wrongKey)
	if err := rcWrong.HandleKeyMismatch(ctx); err != nil {
		t.Fatalf("HandleKeyMismatch: %v", err)
	}
	reloaded, err := st.GetOutbound(ctx, ob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.NeedsReentry {
		t.Fatalf("expected needs_reentry=true after key mismatch")
	}
}

func TestE2_CapabilityCheck_LoopDetection_409_RevisionBump(t *testing.T) {
	ctx := context.Background()
	srv, st, _, rc, cookie := newE2TestServer(t, "")

	nA, err := st.CreateNode(ctx, "node-a", "1.1.1.1", "hA")
	if err != nil {
		t.Fatal(err)
	}
	nB, err := st.CreateNode(ctx, "node-b", "2.2.2.2", "hB")
	if err != nil {
		t.Fatal(err)
	}
	nC, err := st.CreateNode(ctx, "node-c", "3.3.3.3", "hC")
	if err != nil {
		t.Fatal(err)
	}
	usr, err := st.CreateUser(ctx, store.User{
		Name: "u1", UUID: "11111111-1111-4111-8111-111111111111",
		SSKey: "c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=", Enabled: true, SubToken: "tok1",
	})
	if err != nil {
		t.Fatal(err)
	}

	mkInbound := func(nodeID int64, tag string) store.Inbound {
		inb, err := st.CreateInbound(ctx, store.Inbound{
			NodeID: nodeID, Tag: tag, Protocol: wire.ProtoVLESS, Listen: "::", Port: 443,
			SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"none"}}`, AllUsers: true, Enabled: true,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return inb
	}
	inA := mkInbound(nA.ID, "in-a")
	inB := mkInbound(nB.ID, "in-b")
	inC := mkInbound(nC.ID, "in-c")

	mkNodeOB := func(name string, targetInb int64) int64 {
		rec := doJSON(t, srv, cookie, http.MethodPost, "/api/outbounds", map[string]any{
			"name":              name,
			"type":              "node",
			"target_inbound_id": targetInb,
			"via_user_id":       usr.ID,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create outbound %s: %d %s", name, rec.Code, rec.Body.String())
		}
		var dto struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &dto)
		return dto.ID
	}
	obToA := mkNodeOB("to-a", inA.ID)
	obToB := mkNodeOB("to-b", inB.ID)
	obToC := mkNodeOB("to-c", inC.ID)

	mkRS := func(name, defOB string) int64 {
		rec := doJSON(t, srv, cookie, http.MethodPost, "/api/route-sets", map[string]any{
			"name": name, "default_outbound": defOB,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create route set %s: %d %s", name, rec.Code, rec.Body.String())
		}
		var dto struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &dto)
		return dto.ID
	}
	rsA := mkRS("rs-a", fmt.Sprintf("out-%d", obToB))
	rsB := mkRS("rs-b", fmt.Sprintf("out-%d", obToC))
	rsC := mkRS("rs-c", fmt.Sprintf("out-%d", obToA))
	rsSelf := mkRS("rs-self", fmt.Sprintf("out-%d", obToA))

	// 1. Old Agent (no routing.v1 capability) -> 409 agent_upgrade_required
	rec := doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/nodes/%d", nA.ID), map[string]any{
		"route_set_id": rsA,
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "agent_upgrade_required") {
		t.Fatalf("expected 409 agent_upgrade_required, got %d %s", rec.Code, rec.Body.String())
	}

	for _, nid := range []int64{nA.ID, nB.ID, nC.ID} {
		if err := st.UpdateNodeCapabilities(ctx, nid, []string{wire.CapRouting}); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Direct self-loop A -> A must fail with 400 outbound_loop
	rec = doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/nodes/%d", nA.ID), map[string]any{
		"route_set_id": rsSelf,
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "outbound_loop") {
		t.Fatalf("expected 400 outbound_loop for direct loop, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Multi-hop loop: bind A->rsA(toB), B->rsB(toC), then C->rsC(toA) must fail!
	for _, pair := range [][2]int64{{nA.ID, rsA}, {nB.ID, rsB}} {
		rec = doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/nodes/%d", pair[0]), map[string]any{
			"route_set_id": pair[1],
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("bind node %d -> rs %d failed: %d %s", pair[0], pair[1], rec.Code, rec.Body.String())
		}
	}
	rec = doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/nodes/%d", nC.ID), map[string]any{
		"route_set_id": rsC,
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "outbound_loop") {
		t.Fatalf("expected 400 outbound_loop for 3-hop cycle, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Verify configbuild produces expanded node outbound on node A
	snap, err := configbuild.BuildForNodeWithOptions(ctx, st, nA.ID, nil, rc)
	if err != nil {
		t.Fatalf("BuildForNodeWithOptions: %v", err)
	}
	if snap.Routing == nil || len(snap.Outbounds) != 1 || snap.Outbounds[0].Type != wire.OutboundTypeNode {
		t.Fatalf("unexpected snapshot routing/outbounds: routing=%+v outbounds=%+v", snap.Routing, snap.Outbounds)
	}

	// 5. Deleting referenced outbound or route set returns 409
	rec = doJSON(t, srv, cookie, http.MethodDelete, fmt.Sprintf("/api/outbounds/%d", obToB), nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "outbound_in_use") {
		t.Fatalf("expected 409 outbound_in_use, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, srv, cookie, http.MethodDelete, fmt.Sprintf("/api/route-sets/%d", rsA), nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "route_set_in_use") {
		t.Fatalf("expected 409 route_set_in_use, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Revision bump联动
	getRev := func(nodeID int64) int64 {
		n, err := st.GetNode(ctx, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		return n.Revision
	}
	rev0 := getRev(nA.ID)

	rec = doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/outbounds/%d", obToB), map[string]any{
		"name": "to-b-renamed",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update outbound: %d %s", rec.Code, rec.Body.String())
	}
	rev1 := getRev(nA.ID)
	if rev1 <= rev0 {
		t.Fatalf("expected node A revision bump on outbound update: %d -> %d", rev0, rev1)
	}

	rec = doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/inbounds/%d", inB.ID), map[string]any{
		"port": 8443,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update inbound: %d %s", rec.Code, rec.Body.String())
	}
	rev2 := getRev(nA.ID)
	if rev2 <= rev1 {
		t.Fatalf("expected node A revision bump on target inbound update: %d -> %d", rev1, rev2)
	}

	rec = doJSON(t, srv, cookie, http.MethodPost, fmt.Sprintf("/api/users/%d/reset-credentials", usr.ID), map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("reset user creds: %d %s", rec.Code, rec.Body.String())
	}
	rev3 := getRev(nA.ID)
	if rev3 <= rev2 {
		t.Fatalf("expected node A revision bump on user credential reset: %d -> %d", rev2, rev3)
	}

	rec = doJSON(t, srv, cookie, http.MethodPost, fmt.Sprintf("/api/route-sets/%d/templates/block_private", rsA), map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("apply template: %d %s", rec.Code, rec.Body.String())
	}
	rev4 := getRev(nA.ID)
	if rev4 <= rev3 {
		t.Fatalf("expected node A revision bump on apply-template: %d -> %d", rev3, rev4)
	}
}

func TestE2_WarpRegister_And_GeoDataPublicDownload(t *testing.T) {
	peerPub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	clientID := base64.StdEncoding.EncodeToString([]byte{12, 34, 56})
	cfMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/reg") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "dev-12345",
			"token": "tok-secret-xyz",
			"account": map[string]any{
				"license": "lic-free-001",
			},
			"config": map[string]any{
				"client_id": clientID,
				"interface": map[string]any{
					"addresses": map[string]string{
						"v4": "172.16.0.2",
						"v6": "2606:4700:110::2",
					},
				},
				"peers": []map[string]any{
					{
						"public_key": peerPub,
						"endpoint":   map[string]string{"v4": "162.159.192.1:2408"},
					},
				},
			},
		})
	}))
	defer cfMock.Close()

	srv, st, _, _, cookie := newE2TestServer(t, cfMock.URL)
	nodeW, err := st.CreateNode(context.Background(), "warp-node", "4.4.4.4", "hW")
	if err != nil {
		t.Fatal(err)
	}

	rec := doJSON(t, srv, cookie, http.MethodPost, "/api/outbounds/warp/register", map[string]any{
		"name":    "warp-test",
		"node_id": nodeW.ID,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("warp register: %d %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		ID       int64           `json:"id"`
		Type     string          `json:"type"`
		Settings json.RawMessage `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &regResp); err != nil {
		t.Fatal(err)
	}
	if regResp.ID <= 0 || regResp.Type != wire.OutboundTypeWireGuard {
		t.Fatalf("unexpected warp outbound response: %+v", regResp)
	}
	if !strings.Contains(string(regResp.Settings), `"has_secret_key":true`) {
		t.Fatalf("expected masked secret_key in response: %s", string(regResp.Settings))
	}
	if !strings.Contains(string(regResp.Settings), `"reserved":[12,34,56]`) {
		t.Fatalf("expected reserved [12,34,56] in response: %s", string(regResp.Settings))
	}
	wa, err := st.GetWarpAccount(context.Background(), regResp.ID, nodeW.ID)
	if err != nil || wa.DeviceID != "dev-12345" {
		t.Fatalf("expected warp_account dev-12345, got %+v, err=%v", wa, err)
	}

	gsData := router.EncodeGeoSiteDat(map[string][]*xraygeo.Domain{
		"testcat": {{Type: xraygeo.Domain_Domain, Value: "a.test"}},
	})
	sum := sha256.Sum256(gsData)
	gsSHA := hex.EncodeToString(sum[:])

	geoMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(gsData)
	}))
	defer geoMock.Close()

	rec = doJSON(t, srv, cookie, http.MethodPut, "/api/geodata/settings", map[string]any{
		"geosite_source":   geoMock.URL + "/geosite.dat",
		"allow_private_ip": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put geodata settings: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, srv, cookie, http.MethodPost, "/api/geodata/update", map[string]any{
		"kinds": []string{"geosite"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("geodata update: %d %s", rec.Code, rec.Body.String())
	}

	// Download WITHOUT session cookie (public endpoint for Agents)
	dlReq := httptest.NewRequest(http.MethodGet, "/dl/geodata/geosite-"+gsSHA+".dat", nil)
	dlRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || !bytes.Equal(dlRec.Body.Bytes(), gsData) {
		t.Fatalf("public /dl/geodata failed: status=%d len=%d", dlRec.Code, dlRec.Body.Len())
	}
}

func TestQ1_M4_GeoDataSettingsValidation(t *testing.T) {
	srv, _, _, _, cookie := newE2TestServer(t, "")

	badCases := []struct {
		name string
		body map[string]any
	}{
		{"geosite invalid scheme", map[string]any{"geosite_source": "file:///etc/passwd"}},
		{"geoip invalid scheme", map[string]any{"geoip_source": "ftp://example.com/geoip.dat"}},
		{"geosite url with quote", map[string]any{"geosite_source": "https://example.com/a'b.dat"}},
		{"geosite too long", map[string]any{"geosite_source": "https://example.com/" + strings.Repeat("a", 1020)}},
		{"warp_api_version too long", map[string]any{"warp_api_version": strings.Repeat("v", 65)}},
		{"warp_api_version with slash", map[string]any{"warp_api_version": "v0a2158/evil"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSON(t, srv, cookie, http.MethodPut, "/api/geodata/settings", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Valid presets and URL
	rec := doJSON(t, srv, cookie, http.MethodPut, "/api/geodata/settings", map[string]any{
		"geosite_source":   "v2fly",
		"geoip_source":     "https://example.com/geoip.dat",
		"warp_api_version": "v0a2158",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid geodata settings, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestE2_AutoWarpPerNode_And_UnavailableOutboundWarnings(t *testing.T) {
	ctx := context.Background()
	peerPub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	clientID := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	var (
		cfMu           sync.Mutex
		regSeq         int
		deletedDevices []string
	)
	cfMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reg") {
			cfMu.Lock()
			regSeq++
			seq := regSeq
			cfMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      fmt.Sprintf("dev-auto-%d", seq),
				"token":   "tok-auto",
				"account": map[string]any{"license": "lic-free"},
				"config": map[string]any{
					"client_id": clientID,
					"interface": map[string]any{"addresses": map[string]string{"v4": "172.16.0.2"}},
					"peers":     []map[string]any{{"public_key": peerPub, "endpoint": map[string]string{"v4": "162.159.192.1:2408"}}},
				},
			})
			return
		}
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/reg/") {
			cfMu.Lock()
			deletedDevices = append(deletedDevices, r.URL.Path)
			cfMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer cfMock.Close()

	srv, st, _, rc, cookie := newE2TestServer(t, cfMock.URL)
	n1, err := st.CreateNode(ctx, "auto-n1", "10.0.0.1", "hn1")
	if err != nil {
		t.Fatal(err)
	}
	n2, err := st.CreateNode(ctx, "auto-n2", "10.0.0.2", "hn2")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.UpdateNodeCapabilities(ctx, n1.ID, []string{wire.CapRouting})
	_ = st.UpdateNodeCapabilities(ctx, n2.ID, []string{wire.CapRouting})

	// 1. Create global auto-register WARP outbound (node_id omitted)
	rec := doJSON(t, srv, cookie, http.MethodPost, "/api/outbounds/warp/register", map[string]any{
		"name": "warp-global-auto",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create auto warp: %d %s", rec.Code, rec.Body.String())
	}
	var autoOB struct {
		ID     int64  `json:"id"`
		NodeID *int64 `json:"node_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &autoOB)
	if autoOB.ID <= 0 || autoOB.NodeID != nil {
		t.Fatalf("expected global auto warp with node_id=nil, got %+v", autoOB)
	}

	// 2. Create manual WG outbound bound ONLY to n1
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	rec = doJSON(t, srv, cookie, http.MethodPost, "/api/outbounds", map[string]any{
		"name":    "wg-only-n1",
		"type":    "wireguard",
		"node_id": n1.ID,
		"settings": map[string]any{
			"secret_key":      validKey,
			"peer_public_key": validKey,
			"endpoint":        "1.2.3.4:51820",
			"address":         []string{"10.0.0.2/32"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create manual wg: %d %s", rec.Code, rec.Body.String())
	}
	var manualOB struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &manualOB)

	// 3. Create shared route set referencing BOTH autoOB and manualOB
	rec = doJSON(t, srv, cookie, http.MethodPost, "/api/route-sets", map[string]any{
		"name":             "rs-shared",
		"default_outbound": "direct",
		"rules": []map[string]any{
			{"outbound": fmt.Sprintf("out-%d", autoOB.ID), "conditions": map[string]any{"domain_suffix": []string{"netflix.com"}}},
			{"outbound": fmt.Sprintf("out-%d", manualOB.ID), "conditions": map[string]any{"domain_suffix": []string{"manual.test"}}},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create route set: %d %s", rec.Code, rec.Body.String())
	}
	var rsResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rsResp)

	// 4. Bind shared route set to BOTH n1 and n2 — MUST succeed (no 400 for manualOB on n2!)
	for _, nid := range []int64{n1.ID, n2.ID} {
		rec = doJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/nodes/%d", nid), map[string]any{
			"route_set_id": rsResp.ID,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("bind node %d failed: %d %s", nid, rec.Code, rec.Body.String())
		}
	}

	// 5. Wait for async auto WARP registration on n1 and n2
	ready := false
	for i := 0; i < 100; i++ {
		a1, e1 := st.GetWarpAccount(ctx, autoOB.ID, n1.ID)
		a2, e2 := st.GetWarpAccount(ctx, autoOB.ID, n2.ID)
		if e1 == nil && e2 == nil && a1.Status == store.WarpStatusReady && a2.Status == store.WarpStatusReady {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("auto warp accounts did not become ready on n1 & n2")
	}

	// 6. Verify configbuild for n2: has autoOB, SKIPS manualOB rule (only 1 rule, 1 outbound)
	snap2, err := configbuild.BuildForNodeWithOptions(ctx, st, n2.ID, nil, rc)
	if err != nil {
		t.Fatalf("BuildForNodeWithOptions n2: %v", err)
	}
	if len(snap2.Outbounds) != 1 || snap2.Outbounds[0].Tag != fmt.Sprintf("out-%d", autoOB.ID) {
		t.Fatalf("n2 outbounds mismatch: %+v", snap2.Outbounds)
	}
	if snap2.Routing == nil || len(snap2.Routing.Rules) != 1 {
		t.Fatalf("n2 should have 1 rule (manualOB skipped), got %+v", snap2.Routing)
	}

	// 7. Verify GET /api/route-sets/{id} returns warnings for manualOB on n2
	rec = doJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/route-sets/%d", rsResp.ID), nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "outbound_unavailable_on_node") {
		t.Fatalf("expected outbound_unavailable_on_node warning, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. Verify GET /api/outbounds/{id}/nodes returns per-node status
	rec = doJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/outbounds/%d/nodes", autoOB.ID), nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"warp_status":"ready"`) {
		t.Fatalf("expected per-node warp_status ready, got %d %s", rec.Code, rec.Body.String())
	}

	// 9. Delete node n2 -> warp_accounts for n2 cascade-deleted
	rec = doJSON(t, srv, cookie, http.MethodDelete, fmt.Sprintf("/api/nodes/%d", n2.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete node n2: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := st.GetWarpAccount(ctx, autoOB.ID, n2.ID); !strings.Contains(fmt.Sprint(err), "not found") {
		t.Fatalf("expected n2 warp_account cascade-deleted, err=%v", err)
	}
}
