package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

func TestRegenerateSubNodeNamesAllScenarios(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginAdminAtPath(t, srv, "")
	ctx := context.Background()

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 先将命名模板设为基于 {name}（入站名称），以完整验证旧国旗/无国旗/序号/自定义入站名/同入站多节点连带变化
	if err := st.SetSetting(ctx, subscription.SettingNameTemplateDirect, "{name}"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, subscription.SettingNameTemplateRelay, "{relay} → {name}"); err != nil {
		t.Fatal(err)
	}

	// 1) 创建节点：
	// - hkNode: 手动地区 HK（用来模拟旧国旗 CN -> HK，无国旗 -> HK，序号保留，自定义入站名不动）
	// - noFlagNode: 无地区（用来模拟旧国旗 CN -> 无国旗，无多余空格）
	// - relayNode: 中转节点
	hkNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK", Address: "203.0.113.10", TokenHash: "h-hk"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, hkNode.ID, "HK", "203.0.113.10", "", hkNode.EgressIPs, "HK", true, 0, hkNode.RouteSetID, store.NodeQuotaConfig{}, nil); err != nil {
		t.Fatal(err)
	}
	noFlagNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "NoFlag", Address: "203.0.113.11", TokenHash: "h-nf"})
	if err != nil {
		t.Fatal(err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "CNRelay", Address: "203.0.113.12", TokenHash: "h-rn"})
	if err != nil {
		t.Fatal(err)
	}

	// 2) 创建各类入站：
	// - inbOldFlag1: 旧国旗自动名 "🇨🇳 HK | Socks5"（将被重生成为 "🇭🇰 HK | Socks5"）
	// - inbOldFlag2: 旧国旗带序号自动名 "🇨🇳 HK | Socks5 2"（将被重生成为 "🇭🇰 HK | Socks5 2"）
	// - inbNoFlag: 无国旗自动名 "HK | VLESS"（将被重生成为 "🇭🇰 HK | VLESS"）
	// - inbAlreadyOK: 已经符合当前规则 "🇭🇰 HK | Trojan"（不变化）
	// - inbCustom: 管理员自定义入站名 "香港游戏专线"（inbound_name_custom=true，永远不改）
	// - inbRemoveFlag: 在无地区节点上带旧国旗 "🇨🇳 NoFlag | Socks5"（将被重生成为 "NoFlag | Socks5"）
	inbOldFlag1, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-s5-1", Name: "🇨🇳 HK | Socks5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18001, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbOldFlag2, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-s5-2", Name: "🇨🇳 HK | Socks5 2", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18002, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbNoFlag, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-vless", Name: "HK | VLESS", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 18003, SettingsJSON: `{"transport":"tcp","security":"none"}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbAlreadyOK, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-trojan", Name: "🇭🇰 HK | Trojan", Protocol: wire.ProtoTrojan,
		Listen: "::", Port: 18004, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbCustom, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-custom", Name: "香港游戏专线", Protocol: wire.ProtoTrojan,
		Listen: "::", Port: 18005, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbRemoveFlag, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: noFlagNode.ID, Tag: "nf-s5", Name: "🇨🇳 NoFlag | Socks5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18006, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 为 inbOldFlag1 建一条中转，验证同一入站对应多个订阅节点（直连 + 中转）时的连带更新
	if _, _, err := st.CreateRelayForwards(ctx, inbOldFlag1.ID, []store.RelayCreateItem{
		{NodeID: relayNode.ID, Port: 28001, Name: "cn-to-hk"},
	}); err != nil {
		t.Fatal(err)
	}

	// 查出全部 sub_nodes，给 inbAlreadyOK 对应的直连节点设置自定义 sub_nodes.name
	allSNs, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var (
		snOldFlag1Direct store.SubNode
		snOldFlag1Relay  store.SubNode
		snOldFlag2       store.SubNode
		snNoFlag         store.SubNode
		snAlreadyOK      store.SubNode
		snCustomInb      store.SubNode
		snRemoveFlag     store.SubNode
	)
	for _, sn := range allSNs {
		switch {
		case sn.InboundID == inbOldFlag1.ID && sn.Kind == store.SubNodeKindDirect:
			snOldFlag1Direct = sn
		case sn.InboundID == inbOldFlag1.ID && sn.Kind == store.SubNodeKindRelay:
			snOldFlag1Relay = sn
		case sn.InboundID == inbOldFlag2.ID:
			snOldFlag2 = sn
		case sn.InboundID == inbNoFlag.ID:
			snNoFlag = sn
		case sn.InboundID == inbAlreadyOK.ID:
			snAlreadyOK = sn
		case sn.InboundID == inbCustom.ID:
			snCustomInb = sn
		case sn.InboundID == inbRemoveFlag.ID:
			snRemoveFlag = sn
		}
	}

	customSNName := "管理员手工命名"
	if _, err := st.UpdateSubNode(ctx, snAlreadyOK.ID, nil, nil, &customSNName); err != nil {
		t.Fatal(err)
	}

	// 记下执行前的 node revision、sort、visible，确认执行不会改动它们
	hkNodeBefore, err := st.GetNode(ctx, hkNode.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 3) 非法 ids 校验（空数组 / 重复 / 不存在 / 负数）均返回 400 且不改库
	for _, tc := range []struct {
		name string
		ids  []int64
	}{
		{"empty", []int64{}},
		{"duplicate", []int64{snOldFlag1Direct.ID, snOldFlag1Direct.ID}},
		{"not_found", []int64{snOldFlag1Direct.ID, 999999}},
		{"non_positive", []int64{0}},
	} {
		rr := doJSON(http.MethodPost, "/api/sub-nodes/regenerate-names", map[string]any{
			"dry_run": false,
			"ids":     tc.ids,
		})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid ids (%s): got %d, want 400: %s", tc.name, rr.Code, rr.Body.String())
		}
	}
	// 确认库未被改动
	if gotInb, err := st.GetInbound(ctx, inbOldFlag1.ID); err != nil || gotInb.Name != "🇨🇳 HK | Socks5" {
		t.Fatalf("invalid ids mutated inbound: %+v err=%v", gotInb, err)
	}

	// 4) 干跑预览 dry_run=true
	type regenItem struct {
		ID                int64  `json:"id"`
		Kind              string `json:"kind"`
		InboundID         int64  `json:"inbound_id"`
		OldName           string `json:"old_name"`
		NewName           string `json:"new_name"`
		Changed           bool   `json:"changed"`
		Custom            bool   `json:"custom"`
		InboundNameCustom bool   `json:"inbound_name_custom"`
		Cascaded          bool   `json:"cascaded"`
	}
	type regenResp struct {
		DryRun             bool        `json:"dry_run"`
		Items              []regenItem `json:"items"`
		CascadedItems      []regenItem `json:"cascaded_items"`
		ChangedCount       int         `json:"changed_count"`
		CustomCount        int         `json:"custom_count"`
		InboundCustomCount int         `json:"inbound_custom_count"`
		UpdatedCount       int         `json:"updated_count"`
		UpdatedSubNodes    int         `json:"updated_sub_nodes"`
		UpdatedInbounds    int         `json:"updated_inbounds"`
	}

	rr := doJSON(http.MethodPost, "/api/sub-nodes/regenerate-names", map[string]any{"dry_run": true})
	if rr.Code != http.StatusOK {
		t.Fatalf("dry_run: %d %s", rr.Code, rr.Body.String())
	}
	var preview regenResp
	if err := json.Unmarshal(rr.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if !preview.DryRun {
		t.Fatalf("expected dry_run=true")
	}
	if preview.InboundCustomCount != 1 {
		t.Fatalf("expected inbound_custom_count=1, got %d", preview.InboundCustomCount)
	}
	if preview.CustomCount != 1 {
		t.Fatalf("expected custom_count=1, got %d", preview.CustomCount)
	}
	prevByID := make(map[int64]regenItem, len(preview.Items))
	for _, it := range preview.Items {
		prevByID[it.ID] = it
	}
	// 逐项核对预览结果
	if it := prevByID[snOldFlag1Direct.ID]; !it.Changed || it.Custom || it.InboundNameCustom || it.OldName != "🇨🇳 HK | Socks5" || it.NewName != "🇭🇰 HK | Socks5" {
		t.Fatalf("unexpected preview for snOldFlag1Direct: %+v", it)
	}
	if it := prevByID[snOldFlag1Relay.ID]; !it.Changed || it.Custom || it.OldName != "CNRelay → 🇨🇳 HK | Socks5" || it.NewName != "CNRelay → 🇭🇰 HK | Socks5" {
		t.Fatalf("unexpected preview for snOldFlag1Relay: %+v", it)
	}
	if it := prevByID[snOldFlag2.ID]; !it.Changed || it.NewName != "🇭🇰 HK | Socks5 2" {
		t.Fatalf("unexpected preview for snOldFlag2: %+v", it)
	}
	if it := prevByID[snNoFlag.ID]; !it.Changed || it.NewName != "🇭🇰 HK | VLESS" {
		t.Fatalf("unexpected preview for snNoFlag: %+v", it)
	}
	if it := prevByID[snAlreadyOK.ID]; !it.Changed || !it.Custom || it.OldName != customSNName || it.NewName != "🇭🇰 HK | Trojan" {
		t.Fatalf("unexpected preview for snAlreadyOK (custom sub_node name): %+v", it)
	}
	if it := prevByID[snCustomInb.ID]; it.Changed || !it.InboundNameCustom || it.OldName != "香港游戏专线" || it.NewName != "香港游戏专线" {
		t.Fatalf("unexpected preview for snCustomInb (custom inbound name must stay untouched): %+v", it)
	}
	if it := prevByID[snRemoveFlag.ID]; !it.Changed || it.NewName != "NoFlag | Socks5" {
		t.Fatalf("unexpected preview for snRemoveFlag: %+v", it)
	}

	// 5) 仅选中 snOldFlag1Direct 执行，验证同入站中转节点 snOldFlag1Relay 连带变化并出现在 cascaded_items
	rr = doJSON(http.MethodPost, "/api/sub-nodes/regenerate-names", map[string]any{
		"dry_run": false,
		"ids":     []int64{snOldFlag1Direct.ID},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("apply single direct with relay cascade: %d %s", rr.Code, rr.Body.String())
	}
	var cascadeRes regenResp
	if err := json.Unmarshal(rr.Body.Bytes(), &cascadeRes); err != nil {
		t.Fatal(err)
	}
	if cascadeRes.UpdatedInbounds != 1 || len(cascadeRes.CascadedItems) != 1 || cascadeRes.CascadedItems[0].ID != snOldFlag1Relay.ID {
		t.Fatalf("expected 1 cascaded relay item (%d), got: %+v", snOldFlag1Relay.ID, cascadeRes)
	}
	if cascadeRes.CascadedItems[0].NewName != "CNRelay → 🇭🇰 HK | Socks5" || !cascadeRes.CascadedItems[0].Cascaded {
		t.Fatalf("unexpected cascaded item: %+v", cascadeRes.CascadedItems[0])
	}

	// 6) 执行其余全部节点（含自定义 sub_node 名与自定义入站名），验证：
	//    - 自定义 sub_node 名被清空
	//    - 自定义入站名 "香港游戏专线" 保持不动
	//    - 实际结果与干跑预览完全一致
	remainingIDs := []int64{snOldFlag2.ID, snNoFlag.ID, snAlreadyOK.ID, snCustomInb.ID, snRemoveFlag.ID}
	rr = doJSON(http.MethodPost, "/api/sub-nodes/regenerate-names", map[string]any{
		"dry_run": false,
		"ids":     remainingIDs,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("apply remaining: %d %s", rr.Code, rr.Body.String())
	}
	var applyRes regenResp
	if err := json.Unmarshal(rr.Body.Bytes(), &applyRes); err != nil {
		t.Fatal(err)
	}
	if applyRes.UpdatedSubNodes != 1 || applyRes.UpdatedInbounds != 3 {
		t.Fatalf("expected updated_sub_nodes=1 updated_inbounds=3, got %+v", applyRes)
	}

	// 校验 GET /api/sub-nodes 实际展示名与干跑预览完全一致
	rr = doJSON(http.MethodGet, "/api/sub-nodes", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/sub-nodes: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		SubNodes []store.SubNode `json:"sub_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	for _, sn := range listResp.SubNodes {
		if want := prevByID[sn.ID].NewName; sn.DisplayName != want {
			t.Fatalf("sub_node %d display_name %q != dry_run preview %q", sn.ID, sn.DisplayName, want)
		}
		if sn.ID == snCustomInb.ID && sn.InboundName != "香港游戏专线" {
			t.Fatalf("custom inbound name was modified: %q", sn.InboundName)
		}
		if sn.ID == snAlreadyOK.ID && sn.Name != "" {
			t.Fatalf("custom sub_node name was not cleared: %q", sn.Name)
		}
	}

	// 7) 幂等性：再次干跑与再次执行，应为 0 变更且序号不变
	rr = doJSON(http.MethodPost, "/api/sub-nodes/regenerate-names", map[string]any{"dry_run": true})
	if rr.Code != http.StatusOK {
		t.Fatalf("second dry_run: %d %s", rr.Code, rr.Body.String())
	}
	var preview2 regenResp
	_ = json.Unmarshal(rr.Body.Bytes(), &preview2)
	if preview2.ChangedCount != 0 {
		t.Fatalf("expected 0 changes on idempotent dry_run, got %d: %+v", preview2.ChangedCount, preview2.Items)
	}
	allIDs := make([]int64, 0, len(allSNs))
	for _, sn := range allSNs {
		allIDs = append(allIDs, sn.ID)
	}
	rr = doJSON(http.MethodPost, "/api/sub-nodes/regenerate-names", map[string]any{
		"dry_run": false,
		"ids":     allIDs,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("second apply: %d %s", rr.Code, rr.Body.String())
	}
	var apply2 regenResp
	_ = json.Unmarshal(rr.Body.Bytes(), &apply2)
	if apply2.UpdatedCount != 0 || apply2.UpdatedSubNodes != 0 || apply2.UpdatedInbounds != 0 {
		t.Fatalf("expected 0 updates on idempotent apply, got %+v", apply2)
	}

	// 8) 验证不触发节点配置版本变化，且写入审计日志
	hkNodeAfter, err := st.GetNode(ctx, hkNode.ID)
	if err != nil {
		t.Fatal(err)
	}
	if hkNodeAfter.Revision != hkNodeBefore.Revision {
		t.Fatalf("node revision changed: %d -> %d (must not trigger config push)", hkNodeBefore.Revision, hkNodeAfter.Revision)
	}
	logs, err := st.ListAuditLogs(ctx, 20, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundAudit := false
	for _, l := range logs {
		if l.Action == "sub_node.regenerate_names" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected sub_node.regenerate_names audit log, got %+v", logs)
	}

	// 9) Amend1 一致性验证：切换模板为 "{flag} {node} | {protocol}"，验证管理端 display_name 与订阅实际输出一致
	if err := st.SetSetting(ctx, subscription.SettingNameTemplateDirect, "{flag} {node} | {protocol}"); err != nil {
		t.Fatal(err)
	}
	rrUser := doJSON(http.MethodPost, "/api/users", map[string]any{"name": "subcheck"})
	if rrUser.Code != http.StatusCreated {
		t.Fatalf("POST /api/users: %d %s", rrUser.Code, rrUser.Body.String())
	}
	var createdUserResp struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	if err := json.Unmarshal(rrUser.Body.Bytes(), &createdUserResp); err != nil {
		t.Fatal(err)
	}
	u := store.User{ID: createdUserResp.ID, SubToken: createdUserResp.SubToken}
	mustBindAllSubNodesPlan(t, st, "all-plan", u.ID)

	rr = doJSON(http.MethodGet, "/api/sub-nodes", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/sub-nodes after template change: %d", rr.Code)
	}
	var listAfterTmpl struct {
		SubNodes []store.SubNode `json:"sub_nodes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listAfterTmpl)
	adminDispByInb := make(map[int64]string)
	for _, sn := range listAfterTmpl.SubNodes {
		if sn.Kind == store.SubNodeKindDirect {
			adminDispByInb[sn.InboundID] = sn.DisplayName
		}
	}
	if adminDispByInb[inbOldFlag1.ID] != "🇭🇰 HK | Socks5" {
		t.Fatalf("expected manual-region flag in admin display_name, got %q", adminDispByInb[inbOldFlag1.ID])
	}
	if adminDispByInb[inbRemoveFlag.ID] != "NoFlag | Socks5" {
		t.Fatalf("expected no extra space when no region, got %q", adminDispByInb[inbRemoveFlag.ID])
	}

	// 验证真实订阅链接 /sub/{token}?target=uri 输出的节点名与管理端 display_name 一致
	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken+"?target=uri", nil)
	subRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRR, subReq)
	if subRR.Code != http.StatusOK {
		t.Fatalf("GET /sub/{token}: %d %s", subRR.Code, subRR.Body.String())
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(subRR.Body.String()))
	if err != nil {
		t.Fatalf("decode uri subscription: %v", err)
	}
	var subNames []string
	for _, line := range strings.Split(strings.TrimSpace(string(decoded)), "\n") {
		if idx := strings.LastIndexByte(line, '#'); idx >= 0 {
			if unesc, err := url.QueryUnescape(line[idx+1:]); err == nil {
				subNames = append(subNames, unesc)
			}
		}
	}
	joined := strings.Join(subNames, " | ")
	if !strings.Contains(joined, "🇭🇰 HK | Socks5") || !strings.Contains(joined, "NoFlag | Socks5") {
		t.Fatalf("subscription output names %v missing expected rendered names", subNames)
	}
}
