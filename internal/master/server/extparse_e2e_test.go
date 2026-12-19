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
	"gopkg.in/yaml.v3"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

// TestExtParse_EndToEndPreviewSaveRefreshOrderAndSubscription 验证完整链路：
// 预览 -> 保存 -> 刷新 -> 旧指纹排序兼容 -> 最终 Clash / Surge / sing-box 订阅输出。
func TestExtParse_EndToEndPreviewSaveRefreshOrderAndSubscription(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	// 开启全局外部订阅功能
	if err := st.SetSetting(ctx, extsub.SettingEnabled, "true"); err != nil {
		t.Fatalf("enable ext sources: %v", err)
	}

	// 创建用户并启用门户和外部合并
	pwHash, err := bcrypt.GenerateFromPassword([]byte("demo-portal-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name: "extparse-user", Enabled: true, SubToken: "subtok-extparse",
		UUID: "11111111-1111-1111-1111-111111111111", SocksUser: "extparse", SocksPass: "sp",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	en := true
	ph := string(pwHash)
	user, err = st.UpdateUserPortalConfig(ctx, user.ID, &en, &ph, false)
	if err != nil {
		t.Fatalf("enable portal: %v", err)
	}
	posAfter := store.ExtMergePositionAfter
	if _, err := st.UpdateUserExtMergeSettings(ctx, user.ID, &en, &posAfter); err != nil {
		t.Fatalf("enable ext merge: %v", err)
	}
	rawSess := "portal-sess-extparse"
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		UserID: user.ID, TokenHash: auth.HashToken(rawSess),
		UserAgent: "test-ua", IP: "127.0.0.1", ExpiresAt: store.Now() + 3600,
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	portalCookie := &http.Cookie{Name: PortalSessionCookieName, Value: rawSess}

	// 为用户准备一个 ZProxy 节点 + 套餐，确保订阅中同时有自有节点和外部节点
	zNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ZProxy-Base", Address: "198.51.100.1", TokenHash: "tok-ep-n1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: zNode.ID, Tag: "s5-base", Name: "Base S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19081, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "EP-Plan", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sns[0].ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: user.ID, PlanID: plan.ID,
	}, time.UTC); err != nil {
		t.Fatalf("create user plan: %v", err)
	}

	doPortal := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-ZProxy-Request", "1")
		r.AddCookie(portalCookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	mixedContent := strings.Join([]string{
		`// 注释行在最前面`,
		`🇲🇴 Demo GZ -> Demo MO | Snell = snell, 203.0.113.9, 50004, psk = 0123456789abcdef0123456789abcdef, version = 5`,
		`trojan://demo-tr-pass@203.0.113.10:443?sni=tr.example.com#Demo-Trojan`,
		`Skip-TUIC = tuic, 203.0.113.11, 443, token=secret-do-not-leak`,
	}, "\n")

	// 1. 预览接口
	rr := doPortal(http.MethodPost, "/api/portal/ext-sources/preview", map[string]any{
		"kind":    "manual",
		"content": mixedContent,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("preview: expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	var previewItems []extsub.PreviewNodeDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &previewItems); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if len(previewItems) != 3 {
		t.Fatalf("expected 3 preview items (2 valid + 1 skipped), got %d: %+v", len(previewItems), previewItems)
	}
	if previewItems[0].Name != "🇲🇴 Demo GZ -> Demo MO | Snell" || previewItems[0].Type != wire.ProtoSnell || previewItems[0].SkippedReason != "" {
		t.Fatalf("unexpected preview[0]: %+v", previewItems[0])
	}
	if previewItems[2].Line != 4 || !strings.Contains(previewItems[2].SkippedReason, "第 4 行") || strings.Contains(previewItems[2].SkippedReason, "secret-do-not-leak") {
		t.Fatalf("unexpected skipped preview[2]: %+v", previewItems[2])
	}

	// 2. 保存手动来源
	rr = doPortal(http.MethodPost, "/api/portal/ext-sources", map[string]any{
		"kind":    "manual",
		"name":    "混合 Surge 来源",
		"content": mixedContent,
		"enabled": true,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create source: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created extSourceDetailDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.LastStatus != store.ExtSourceStatusOK || created.NodeCount != 2 || created.SkippedCount != 1 {
		t.Fatalf("unexpected created summary: status=%s nodes=%d skipped=%d err=%q", created.LastStatus, created.NodeCount, created.SkippedCount, created.LastError)
	}

	// 3. 刷新来源
	rr = doPortal(http.MethodPost, fmt.Sprintf("/api/portal/ext-sources/%d/refresh", created.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh source: expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}

	// 4. 旧版 Snell (UDP=false) 指纹排序兼容性验证：把 Snell 排在 ZProxy 节点之前
	legacySnell := subscription.Node{
		Protocol:     wire.ProtoSnell,
		Combo:        subscription.ComboSnellV5,
		Server:       "203.0.113.9",
		Port:         50004,
		UDP:          false, // 旧版默认值
		SnellPSK:     "0123456789abcdef0123456789abcdef",
		SnellVersion: 5,
		SnellObfs:    "off",
	}
	legacyKey := fmt.Sprintf("ext:%d:%s", created.ID, extsub.NodeFingerprint(legacySnell))
	zKey := fmt.Sprintf("zp:d:%d", inb.ID)
	if err := st.ReplaceUserSubOrder(ctx, user.ID, []string{legacyKey, zKey}); err != nil {
		t.Fatalf("ReplaceUserSubOrder: %v", err)
	}

	// 5. 最终用户订阅输出：Clash、Surge、sing-box 均包含该 Snell 节点，且按旧排序排在首位
	fetchSub := func(target string) string {
		r := httptest.NewRequest(http.MethodGet, "/sub/subtok-extparse?target="+target, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /sub target=%s: %d %s", target, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	clashOut := fetchSub("clash")
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(clashOut), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v\n%s", err, clashOut)
	}
	if len(clashDoc.Proxies) < 2 {
		t.Fatalf("expected >=2 proxies in clash output, got %d", len(clashDoc.Proxies))
	}
	// 验证旧指纹排序生效：Snell 排在首位（ZProxy-Base 之前）且字段完整
	p0 := clashDoc.Proxies[0]
	if p0["name"] != "🇲🇴 Demo GZ -> Demo MO | Snell" || p0["server"] != "203.0.113.9" || p0["psk"] != "0123456789abcdef0123456789abcdef" || p0["udp"] != true {
		t.Fatalf("unexpected clash proxy[0]: %+v", p0)
	}

	surgeOut := fetchSub("surge")
	if !strings.Contains(surgeOut, "🇲🇴 Demo GZ -> Demo MO | Snell = snell, 203.0.113.9, 50004, psk=0123456789abcdef0123456789abcdef, version=5") {
		t.Fatalf("surge subscription missing snell line:\n%s", surgeOut)
	}

	sbOut := fetchSub("singbox")
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbOut), &sbDoc); err != nil {
		t.Fatalf("unmarshal singbox json: %v\n%s", err, sbOut)
	}
	foundSBSnell := false
	for _, ob := range sbDoc.Outbounds {
		if ob["type"] == "snell" && ob["tag"] == "🇲🇴 Demo GZ -> Demo MO | Snell" && ob["server"] == "203.0.113.9" {
			foundSBSnell = true
			break
		}
	}
	if !foundSBSnell {
		t.Fatalf("singbox subscription missing snell outbound:\n%s", sbOut)
	}
}

// TestExtParse_LegacyCacheUpgradeCompatAndETag304 验证升级兼容：
//  1. 构造旧格式缓存 JSON（无 SnellUDPOff、UDP=false）→ LoadSourceBundle / LoadMergedExternalNodesForUser / ETag 304 重处理后
//     Snell 自动恢复 UDP=true，Clash 与 Surge 输出与旧版本一致，且已有自定义排序仍生效；
//  2. 新缓存中显式 udp-relay=false（UDP=false, SnellUDPOff=true）加载后保持关闭。
func TestExtParse_LegacyCacheUpgradeCompatAndETag304(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	if err := st.SetSetting(ctx, extsub.SettingEnabled, "true"); err != nil {
		t.Fatalf("enable ext sources: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name: "legacy-snell-user", Enabled: true, SubToken: "subtok-legacy-snell",
		UUID: "22222222-2222-2222-2222-222222222222", SocksUser: "legacy", SocksPass: "sp",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	en := true
	posAfter := store.ExtMergePositionAfter
	if _, err := st.UpdateUserExtMergeSettings(ctx, user.ID, &en, &posAfter); err != nil {
		t.Fatalf("enable ext merge: %v", err)
	}

	zNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ZProxy-Base2", Address: "198.51.100.2", TokenHash: "tok-leg-n1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: zNode.ID, Tag: "s5-leg", Name: "Leg S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19082, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "Leg-Plan", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: []int64{sns[0].ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("create user plan: %v", err)
	}

	// 1. 创建一个模拟 HTTP 304 上游的 URL 来源，并直接写入旧格式缓存 JSON（无 SnellUDPOff，UDP=false）
	srv.extSub.SetTestAllowCIDR("127.0.0.0/8")
	ts304 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"etag-legacy-1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"etag-legacy-1"`)
		_, _ = w.Write([]byte("Legacy-Snell = snell, 203.0.113.80, 50004, psk=legacy-psk-01, version=5\n"))
	}))
	defer ts304.Close()

	urlEnc, err := srv.extSub.EncryptString(ts304.URL)
	if err != nil {
		t.Fatalf("encrypt url: %v", err)
	}
	srcLegacy, err := st.CreateUserExtSourceWithLimit(ctx, store.UserExtSource{
		UserID: user.ID, Kind: store.ExtSourceKindURL, Name: "旧缓存来源",
		URLEnc: urlEnc, UAMode: store.ExtSourceUADefault, Enabled: true, OptionsJSON: `{}`, RefreshIntervalMin: 60,
	}, 10)
	if err != nil {
		t.Fatalf("create legacy source: %v", err)
	}

	// 构造不含 SnellUDPOff 字段的旧版缓存 JSON（UDP=false）
	legacyCacheJSON := `{"nodes":[{"Name":"Legacy-Snell","Source":"external","Entry":"direct","Protocol":"snell","Combo":"snell_v5","Server":"203.0.113.80","Port":50004,"UDP":false,"SnellVersion":5,"SnellObfs":"off","SnellPSK":"legacy-psk-01"}],"skipped":[]}`
	legacyEnc, err := srv.extSub.EncryptString(legacyCacheJSON)
	if err != nil {
		t.Fatalf("encrypt legacy cache: %v", err)
	}
	ok, err := st.SaveExtSourceFetchSuccessIfMatch(ctx, st.CurrentDBInstanceID(), user.ID, srcLegacy.ID, srcLegacy.ConfigGen, store.Now(), legacyEnc, legacyEnc, `"etag-legacy-1"`, 1, 0)
	if err != nil || !ok {
		t.Fatalf("seed legacy cache: ok=%v err=%v", ok, err)
	}

	// 保存旧版 UDP=false 指纹的用户自定义排序（把 Legacy-Snell 排在 ZProxy-Base2 之前）
	oldSnellNode := subscription.Node{
		Protocol: wire.ProtoSnell, Combo: subscription.ComboSnellV5,
		Server: "203.0.113.80", Port: 50004, UDP: false,
		SnellVersion: 5, SnellObfs: "off", SnellPSK: "legacy-psk-01",
	}
	legacyOrderKey := fmt.Sprintf("ext:%d:%s", srcLegacy.ID, extsub.NodeFingerprint(oldSnellNode))
	zOrderKey := fmt.Sprintf("zp:d:%d", inb.ID)
	if err := st.ReplaceUserSubOrder(ctx, user.ID, []string{legacyOrderKey, zOrderKey}); err != nil {
		t.Fatalf("ReplaceUserSubOrder: %v", err)
	}

	// 2. 另建一个新格式手动来源，显式 udp-relay=false（SnellUDPOff=true）
	srcOff, err := st.CreateUserExtSourceWithLimit(ctx, store.UserExtSource{
		UserID: user.ID, Kind: store.ExtSourceKindManual, Name: "显式关UDP来源",
		ContentEnc: "placeholder", UAMode: store.ExtSourceUADefault, Enabled: true, OptionsJSON: `{}`, RefreshIntervalMin: 60,
	}, 10)
	if err != nil {
		t.Fatalf("create explicit-off source: %v", err)
	}
	if err := srv.extSub.ParseManualSourceSync(ctx, srcOff, "Explicit-Off-Snell = snell, 203.0.113.81, 50005, psk=off-psk-02, version=5, udp-relay=false", extsub.Options{}); err != nil {
		t.Fatalf("ParseManualSourceSync: %v", err)
	}

	// 验证 LoadSourceBundle 直接读取旧缓存时已恢复 UDP=true
	bLeg, err := srv.extSub.LoadSourceBundle(ctx, srcLegacy.ID)
	if err != nil || len(bLeg.Nodes) != 1 || !bLeg.Nodes[0].UDP {
		t.Fatalf("LoadSourceBundle legacy cache should upgrade UDP=true, got err=%v nodes=%+v", err, bLeg.Nodes)
	}
	// 验证 LoadSourceBundle 读取显式关闭的新缓存保持 UDP=false
	bOff, err := srv.extSub.LoadSourceBundle(ctx, srcOff.ID)
	if err != nil || len(bOff.Nodes) != 1 || bOff.Nodes[0].UDP || !bOff.Nodes[0].SnellUDPOff {
		t.Fatalf("LoadSourceBundle explicit-off should stay UDP=false, got err=%v nodes=%+v", err, bOff.Nodes)
	}

	// 验证 HTTP 304 ETag 沿用旧 raw 缓存重处理后仍恢复 UDP=true
	if err := srv.extSub.RefreshSource(ctx, srcLegacy); err != nil {
		t.Fatalf("RefreshSource 304: %v", err)
	}
	bAfter304, err := srv.extSub.LoadSourceBundle(ctx, srcLegacy.ID)
	if err != nil || len(bAfter304.Nodes) != 1 || !bAfter304.Nodes[0].UDP {
		t.Fatalf("after ETag 304 legacy Snell should have UDP=true, got err=%v nodes=%+v", err, bAfter304.Nodes)
	}

	// 验证最终订阅输出（Clash 与 Surge）与自定义排序
	fetchSub := func(target string) string {
		r := httptest.NewRequest(http.MethodGet, "/sub/subtok-legacy-snell?target="+target, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /sub target=%s: %d %s", target, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	clashOut := fetchSub("clash")
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(clashOut), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash: %v", err)
	}
	if len(clashDoc.Proxies) != 3 {
		t.Fatalf("expected 3 proxies in clash, got %d: %+v", len(clashDoc.Proxies), clashDoc.Proxies)
	}
	// 旧缓存 Snell 按自定义排序排第 0 位且 udp=true；显式关闭的新缓存 Snell udp=false
	if clashDoc.Proxies[0]["name"] != "Legacy-Snell" || clashDoc.Proxies[0]["udp"] != true {
		t.Fatalf("expected Legacy-Snell first with udp=true, got %+v", clashDoc.Proxies[0])
	}
	if clashDoc.Proxies[2]["name"] != "Explicit-Off-Snell" || clashDoc.Proxies[2]["udp"] != false {
		t.Fatalf("expected Explicit-Off-Snell with udp=false, got %+v", clashDoc.Proxies[2])
	}

	surgeOut := fetchSub("surge")
	if !strings.Contains(surgeOut, "Legacy-Snell = snell, 203.0.113.80, 50004, psk=legacy-psk-01, version=5, reuse=true\n") {
		t.Fatalf("legacy Snell in Surge should match old output without udp-relay=false:\n%s", surgeOut)
	}
	if !strings.Contains(surgeOut, "Explicit-Off-Snell = snell, 203.0.113.81, 50005, psk=off-psk-02, version=5, reuse=true, udp-relay=false") {
		t.Fatalf("explicit-off Snell in Surge should keep udp-relay=false:\n%s", surgeOut)
	}
}
