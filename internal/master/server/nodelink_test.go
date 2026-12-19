package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/wire"
)

// TestAdminUserSubscriptionPreviewLinks_PerUserCredentialsAndNoStore 验证：
// 1. 两个用户访问同一入站，管理端 ?preview=1 返回各自的专属凭据，互不串用；
// 2. 响应头包含 Cache-Control: no-store；
// 3. 公开订阅 /sub/{token} 输出保持纯文本且与 Render 结果逐字节一致。
func TestAdminUserSubscriptionPreviewLinks_PerUserCredentialsAndNoStore(t *testing.T) {
	srv, st, adminCookie := newAudit4Server(t)
	ctx := context.Background()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo HK", Address: "203.0.113.10", TokenHash: "tok-nodelink-n1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	inbSnell, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "demo-snell", Name: "Demo Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0,
		SettingsJSON: `{"version":5,"port_range_start":50000,"port_range_end":50020,"obfs":"off"}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound snell: %v", err)
	}
	inbSocks, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "demo-socks5", Name: "Demo Socks5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound socks5: %v", err)
	}

	snsSnell, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inbSnell.ID})
	snsSocks, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inbSocks.ID})
	if len(snsSnell) != 1 || len(snsSocks) != 1 {
		t.Fatalf("expected 1 sub_node per inbound, got %d and %d", len(snsSnell), len(snsSocks))
	}

	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "Demo-Plan", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{snsSnell[0].ID, snsSocks[0].ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}

	alice, err := st.CreateUser(ctx, store.User{
		Name: "demo-alice", Enabled: true, SubToken: "tok-sub-alice",
		UUID: "11111111-1111-1111-1111-111111111111",
		SocksUser: "alice-s5", SocksPass: "alice-pass-01",
		SnellPSK: "alice-snell-psk-0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	bob, err := st.CreateUser(ctx, store.User{
		Name: "demo-bob", Enabled: true, SubToken: "tok-sub-bob",
		UUID: "22222222-2222-2222-2222-222222222222",
		SocksUser: "bob-s5", SocksPass: "bob-pass-02",
		SnellPSK: "bob-snell-psk-fedcba9876543210",
	})
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	for _, u := range []store.User{alice, bob} {
		if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, time.UTC); err != nil {
			t.Fatalf("CreateUserPlan %s: %v", u.Name, err)
		}
	}

	type previewNodeJSON struct {
		Name      string `json:"name"`
		Entry     string `json:"entry"`
		RelayNode string `json:"relay_node"`
		Protocol  string `json:"protocol"`
		Included  bool   `json:"included"`
		Reason    string `json:"reason"`
		Link      string `json:"link"`
	}
	type previewResp struct {
		Target  string            `json:"target"`
		Nodes   []previewNodeJSON `json:"nodes"`
		Content string            `json:"content"`
	}
	getPreview := func(uid int64, target string) previewResp {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/users/%d/subscription?preview=1&target=%s", uid, target), nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminCookie})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("preview user=%d target=%s: status=%d body=%s", uid, target, rr.Code, rr.Body.String())
		}
		if cc := rr.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Fatalf("expected Cache-Control: no-store, got %q", cc)
		}
		var out previewResp
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode preview: %v", err)
		}
		return out
	}

	aliceSurge := getPreview(alice.ID, "surge")
	bobSurge := getPreview(bob.ID, "surge")
	if len(aliceSurge.Nodes) != 2 || len(bobSurge.Nodes) != 2 {
		t.Fatalf("expected 2 preview nodes per user, got alice=%d bob=%d", len(aliceSurge.Nodes), len(bobSurge.Nodes))
	}

	// 验证 Snell 与 Socks5 链接含各自专属凭据，且不含对方凭据
	aliceJoined := aliceSurge.Nodes[0].Link + "\n" + aliceSurge.Nodes[1].Link
	bobJoined := bobSurge.Nodes[0].Link + "\n" + bobSurge.Nodes[1].Link

	if !strings.Contains(aliceJoined, alice.SnellPSK) || !strings.Contains(aliceJoined, alice.SocksPass) {
		t.Fatalf("alice links missing her credentials:\n%s", aliceJoined)
	}
	if strings.Contains(aliceJoined, bob.SnellPSK) || strings.Contains(aliceJoined, bob.SocksPass) {
		t.Fatalf("alice links leaked bob credentials:\n%s", aliceJoined)
	}
	if !strings.Contains(bobJoined, bob.SnellPSK) || !strings.Contains(bobJoined, bob.SocksPass) {
		t.Fatalf("bob links missing his credentials:\n%s", bobJoined)
	}
	if strings.Contains(bobJoined, alice.SnellPSK) || strings.Contains(bobJoined, alice.SocksPass) {
		t.Fatalf("bob links leaked alice credentials:\n%s", bobJoined)
	}

	// 验证公开订阅 /sub/{token}?target=surge 输出与预览 content 逐字节一致
	pubReq := httptest.NewRequest(http.MethodGet, "/sub/tok-sub-alice?target=surge", nil)
	pubRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("public sub: status=%d body=%s", pubRec.Code, pubRec.Body.String())
	}
	if pubRec.Body.String() != aliceSurge.Content {
		t.Fatalf("public subscription output differs from preview content:\npub:\n%s\npreview:\n%s", pubRec.Body.String(), aliceSurge.Content)
	}
}

// TestPortalSubscriptionPreview_NeverExposesLink 验证用户门户接口
// GET /api/portal/subscription?preview=1 在 surge/uri/clash 下，即使用户同时有自有节点和外部节点，
// 返回的 nodes 非空且每一项都不包含 link 键。
func TestPortalSubscriptionPreview_NeverExposesLink(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	if err := st.SetSetting(ctx, extsub.SettingEnabled, "true"); err != nil {
		t.Fatalf("enable ext sources: %v", err)
	}

	pwHash, err := bcrypt.GenerateFromPassword([]byte("demo-portal-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name: "demo-portal-user", Enabled: true, SubToken: "tok-sub-portal-nl",
		UUID:      "33333333-3333-3333-3333-333333333333",
		SocksUser: "portal-s5", SocksPass: "portal-pass-03",
		SnellPSK: "portal-snell-psk-0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	en := true
	ph := string(pwHash)
	user, err = st.UpdateUserPortalConfig(ctx, user.ID, &en, &ph, false)
	if err != nil {
		t.Fatalf("UpdateUserPortalConfig: %v", err)
	}
	posAfter := store.ExtMergePositionAfter
	if _, err := st.UpdateUserExtMergeSettings(ctx, user.ID, &en, &posAfter); err != nil {
		t.Fatalf("UpdateUserExtMergeSettings: %v", err)
	}

	rawSess := "portal-sess-nodelink"
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		UserID: user.ID, TokenHash: auth.HashToken(rawSess),
		UserAgent: "test-ua", IP: "127.0.0.1", ExpiresAt: store.Now() + 3600,
	}); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	portalCookie := &http.Cookie{Name: PortalSessionCookieName, Value: rawSess}

	// 自有节点
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.20", TokenHash: "tok-portal-nl-n1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "demo-portal-s5", Name: "Demo Portal Socks5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19082, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "Demo-Portal-Plan", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sns[0].ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: user.ID, PlanID: plan.ID,
	}, time.UTC); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}

	// 外部节点（手动来源）
	var extBody bytes.Buffer
	_ = json.NewEncoder(&extBody).Encode(map[string]any{
		"kind":    "manual",
		"name":    "Demo External",
		"content": "trojan://demo-ext-pass@203.0.113.21:443?sni=ext.example.com#Demo-Ext-Trojan",
		"enabled": true,
	})
	extReq := httptest.NewRequest(http.MethodPost, "/api/portal/ext-sources", &extBody)
	extReq.Header.Set("Content-Type", "application/json")
	extReq.Header.Set("X-ZProxy-Request", "1")
	extReq.AddCookie(portalCookie)
	extRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusCreated {
		t.Fatalf("create ext source: status=%d body=%s", extRec.Code, extRec.Body.String())
	}

	for _, target := range []string{"surge", "uri", "clash"} {
		req := httptest.NewRequest(http.MethodGet, "/api/portal/subscription?preview=1&target="+target, nil)
		req.AddCookie(portalCookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("portal preview target=%s: status=%d body=%s", target, rr.Code, rr.Body.String())
		}
		var body struct {
			Nodes []map[string]any `json:"nodes"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode portal preview target=%s: %v", target, err)
		}
		if len(body.Nodes) < 2 {
			t.Fatalf("portal preview target=%s: expected >=2 nodes (own+external), got %d", target, len(body.Nodes))
		}
		for i, n := range body.Nodes {
			if _, hasLink := n["link"]; hasLink {
				t.Fatalf("portal preview target=%s node[%d] (%v) unexpectedly exposed link field", target, i, n["name"])
			}
		}
	}
}
