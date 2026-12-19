package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/wire"
)

func TestSubOrder_EndToEndAPIAndIsolation(t *testing.T) {
	srv, st, adminCookie := newAudit4Server(t)
	srv.extSub.SetTestAllowCIDR("127.0.0.1/32")
	ctx := context.Background()

	pwHash, _ := bcrypt.GenerateFromPassword([]byte("portal-pass-123"), bcrypt.MinCost)
	makeUser := func(name, subTok string) (store.User, *http.Cookie) {
		u, err := st.CreateUser(ctx, store.User{
			Name: name, Enabled: true, SubToken: subTok,
			UUID: "uuid-" + name, SocksUser: name, SocksPass: "sp",
		})
		if err != nil {
			t.Fatalf("create user %s: %v", name, err)
		}
		en := true
		ph := string(pwHash)
		u, _ = st.UpdateUserPortalConfig(ctx, u.ID, &en, &ph, false)
		rawTok := "sess-" + name
		_, _ = storetest.SeedPortalSession(ctx, st, store.UserSession{
			UserID: u.ID, TokenHash: auth.HashToken(rawTok),
			UserAgent: "test-ua", IP: "127.0.0.1", ExpiresAt: store.Now() + 3600,
		})
		return u, &http.Cookie{Name: PortalSessionCookieName, Value: rawTok}
	}

	userA, cookieA := makeUser("order-alice", "subtok-order-alice")
	userB, cookieB := makeUser("order-bob", "subtok-order-bob")

	// 为 userA 建 2 个 ZProxy 节点（inb1, inb2），为 userB 建 1 个 ZProxy 节点（inb3）
	node1, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ZP-HK", Address: "198.51.100.1", TokenHash: "tok-ord-n1"})
	inb1, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node1.ID, Tag: "s5-hk", Name: "HK S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19001, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	inb2, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node1.ID, Tag: "s5-jp", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19002, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	inb3, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node1.ID, Tag: "s5-us", Name: "US S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19003, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	sn1, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb1.ID})
	sn2, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb2.ID})
	sn3, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb3.ID})
	planA, _ := st.CreatePlan(ctx, store.Plan{
		Name: "plan-a", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sn1[0].ID, sn2[0].ID},
	})
	planB, _ := st.CreatePlan(ctx, store.Plan{
		Name: "plan-b", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sn3[0].ID},
	})
	_, _, _ = st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: userA.ID, PlanID: planA.ID}, time.UTC)
	_, _, _ = st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: userB.ID, PlanID: planB.ID}, time.UTC)

	doAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminCookie})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	doPortal := func(c *http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(c)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 外部订阅功能关闭时，排序接口仍可用，且仅返回 ZProxy 节点，绝不泄露凭据
	r0 := doPortal(cookieA, http.MethodGet, "/api/portal/sub-order", nil)
	if r0.Code != http.StatusOK {
		t.Fatalf("GET /api/portal/sub-order when ext off: %d %s", r0.Code, r0.Body.String())
	}
	if strings.Contains(r0.Body.String(), "uuid-order-alice") || strings.Contains(r0.Body.String(), `"sp"`) {
		t.Fatalf("sub-order response leaked credentials: %s", r0.Body.String())
	}
	var resp0 subOrderRespDTO
	_ = json.Unmarshal(r0.Body.Bytes(), &resp0)
	if resp0.Customized || len(resp0.Items) != 2 {
		t.Fatalf("expected 2 zproxy items and customized=false, got %+v", resp0)
	}

	// 2. 开启外部订阅，为 userA 添加 URL 来源并开启合并
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("socks5://eu:ep@198.51.100.80:1080#Ext-SG\ntrojan://tpw@198.51.100.81:443?sni=sg.example.com#Ext-TW\n"))
	}))
	defer upstream.Close()

	_ = doAdmin(http.MethodPut, "/api/settings", map[string]any{"portal_ext_sources_enabled": true})
	_ = doPortal(cookieA, http.MethodPut, "/api/portal/ext-settings", map[string]any{"merge_enabled": true, "merge_position": "after"})
	cr := doPortal(cookieA, http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind": "url", "name": "机场X", "url": upstream.URL + "/sub", "enabled": true,
	})
	if cr.Code != http.StatusCreated {
		t.Fatalf("create ext source: %d %s", cr.Code, cr.Body.String())
	}
	var created struct{ ID int64 }
	_ = json.Unmarshal(cr.Body.Bytes(), &created)
	srcObj, _ := st.GetUserExtSource(ctx, userA.ID, created.ID)
	if err := srv.extSub.RefreshSource(ctx, srcObj); err != nil {
		t.Fatalf("refresh ext source: %v", err)
	}

	// 3. GET /api/portal/sub-order 应返回 2 ZProxy + 2 External = 4 个节点
	r1 := doPortal(cookieA, http.MethodGet, "/api/portal/sub-order", nil)
	if r1.Code != http.StatusOK {
		t.Fatalf("GET sub-order merged: %d %s", r1.Code, r1.Body.String())
	}
	var resp1 subOrderRespDTO
	_ = json.Unmarshal(r1.Body.Bytes(), &resp1)
	if len(resp1.Items) != 4 {
		t.Fatalf("expected 4 merged items, got %d: %+v", len(resp1.Items), resp1.Items)
	}
	// 默认顺序：inb1(zp), inb2(zp), Ext-SG(ext), Ext-TW(ext)
	kZP1, kZP2, kExt1, kExt2 := resp1.Items[0].Key, resp1.Items[1].Key, resp1.Items[2].Key, resp1.Items[3].Key

	// 4. 用户隔离：userA 不能提交 userB 的节点键（返回 400 invalid_key）
	rB := doPortal(cookieB, http.MethodGet, "/api/portal/sub-order", nil)
	var respB subOrderRespDTO
	_ = json.Unmarshal(rB.Body.Bytes(), &respB)
	if len(respB.Items) != 1 {
		t.Fatalf("expected userB to have 1 item, got %+v", respB)
	}
	badIso := doPortal(cookieA, http.MethodPut, "/api/portal/sub-order", map[string]any{
		"keys": []string{kZP1, respB.Items[0].Key},
	})
	if badIso.Code != http.StatusBadRequest || !strings.Contains(badIso.Body.String(), "invalid_key") {
		t.Fatalf("expected 400 invalid_key when submitting userB key, got %d %s", badIso.Code, badIso.Body.String())
	}

	// 5. 保存交叉混排顺序：Ext-TW -> ZP2 -> Ext-SG -> ZP1
	interleaved := []string{kExt2, kZP2, kExt1, kZP1}
	putRec := doPortal(cookieA, http.MethodPut, "/api/portal/sub-order", map[string]any{"keys": interleaved})
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT sub-order: %d %s", putRec.Code, putRec.Body.String())
	}
	var putResp subOrderRespDTO
	_ = json.Unmarshal(putRec.Body.Bytes(), &putResp)
	if !putResp.Customized || len(putResp.Items) != 4 || putResp.Items[0].Key != kExt2 || putResp.Items[1].Key != kZP2 {
		t.Fatalf("unexpected PUT sub-order response: %+v", putResp)
	}

	// 验证管理端用户详情出现 sub_order_customized=true
	admUser := doAdmin(http.MethodGet, "/api/users/"+strconv.FormatInt(userA.ID, 10), nil)
	if !strings.Contains(admUser.Body.String(), `"sub_order_customized":true`) {
		t.Fatalf("expected admin user detail sub_order_customized=true, got %s", admUser.Body.String())
	}

	// 校验 URI / Clash / sing-box 输出严格按 Ext-TW(198.51.100.81) -> ZP2(19002) -> Ext-SG(198.51.100.80) -> ZP1(19001)
	assertOrder := func(label, text string) {
		t.Helper()
		p1 := strings.Index(text, "198.51.100.81")
		p2 := strings.Index(text, "19002")
		p3 := strings.Index(text, "198.51.100.80")
		p4 := strings.Index(text, "19001")
		if !(p1 >= 0 && p1 < p2 && p2 < p3 && p3 < p4) {
			t.Fatalf("%s order mismatch (p1=%d p2=%d p3=%d p4=%d):\n%s", label, p1, p2, p3, p4, text)
		}
	}
	fetchSub := func(target string) string {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub/subtok-order-alice?target="+target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /sub target=%s: %d %s", target, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	rawURI, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(fetchSub("uri")))
	assertOrder("uri", string(rawURI))
	assertOrder("clash", fetchSub("clash"))
	assertOrder("singbox", fetchSub("singbox"))

	// 6. 外部来源刷新后顺序保持不变
	if err := srv.extSub.RefreshSource(ctx, srcObj); err != nil {
		t.Fatalf("refresh ext source again: %v", err)
	}
	assertOrder("clash-after-refresh", fetchSub("clash"))

	// 7. DELETE /api/portal/sub-order 恢复默认顺序（ZP1(19001) -> ZP2(19002) -> Ext-SG(80) -> Ext-TW(81)）
	delRec := doPortal(cookieA, http.MethodDelete, "/api/portal/sub-order", map[string]any{})
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE sub-order: %d %s", delRec.Code, delRec.Body.String())
	}
	clashDef := fetchSub("clash")
	d1 := strings.Index(clashDef, "19001")
	d2 := strings.Index(clashDef, "19002")
	d3 := strings.Index(clashDef, "198.51.100.80")
	d4 := strings.Index(clashDef, "198.51.100.81")
	if !(d1 >= 0 && d1 < d2 && d2 < d3 && d3 < d4) {
		t.Fatalf("default order not restored after DELETE:\n%s", clashDef)
	}
}
