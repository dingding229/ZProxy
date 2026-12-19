package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestAccessRuleDomainRegexAPIValidationAndCapabilityGating(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookies := loginV9BCAdmin(t, srv)
	ctx := context.Background()

	// 1. Validation: empty, invalid RE2, >2048 chars must return 400 with Chinese message
	for _, tc := range []struct {
		name    string
		pattern string
	}{
		{"empty", ""},
		{"invalid_re2", "[unclosed"},
		{"too_long", strings.Repeat("a", 2049)},
	} {
		rr := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules", map[string]any{
			"name":       tc.name,
			"match_type": wire.AccessRuleMatchDomainRegex,
			"pattern":    tc.pattern,
			"action":     wire.AccessRuleActionBlock,
			"scope_type": wire.AccessRuleScopeGlobal,
		})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("case %s: expected 400, got %d body=%s", tc.name, rr.Code, rr.Body.String())
		}
	}

	// 2. Valid regex rule creation & test matching
	rr := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules", map[string]any{
		"name":       "custom-regex",
		"match_type": wire.AccessRuleMatchDomainRegex,
		"pattern":    `(^|\.)custom-audit\.example$`,
		"action":     wire.AccessRuleActionBlock,
		"scope_type": wire.AccessRuleScopeGlobal,
		"priority":   50,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create domain_regex rule: got %d body=%s", rr.Code, rr.Body.String())
	}

	// Test matching built-in default rule (www.xunlei.com -> hit) and non-match (xunleix.com -> miss)
	rrHit := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules/test", map[string]any{
		"host": "www.xunlei.com",
		"port": 443,
	})
	if rrHit.Code != http.StatusOK {
		t.Fatalf("test hit: got %d body=%s", rrHit.Code, rrHit.Body.String())
	}
	var hitResp struct {
		Matched bool              `json:"matched"`
		Rule    *store.AccessRule `json:"rule"`
	}
	if err := json.Unmarshal(rrHit.Body.Bytes(), &hitResp); err != nil {
		t.Fatalf("unmarshal hit resp: %v", err)
	}
	if !hitResp.Matched || hitResp.Rule == nil || hitResp.Rule.Name != "迅雷与 P2P 下载" {
		t.Fatalf("expected www.xunlei.com to match 迅雷与 P2P 下载, got %+v", hitResp)
	}

	rrMiss := doV9BCJSONReq(t, srv, cookies, http.MethodPost, "/api/access-rules/test", map[string]any{
		"host": "xunleix.com",
		"port": 443,
	})
	var missResp struct {
		Matched bool `json:"matched"`
	}
	if err := json.Unmarshal(rrMiss.Body.Bytes(), &missResp); err != nil {
		t.Fatalf("unmarshal miss resp: %v", err)
	}
	if missResp.Matched {
		t.Fatalf("expected xunleix.com not to match any rule")
	}

	// 3. Capability gating: old Agent without CapAccessRuleDomainRegex must NOT receive domain_regex rules
	apply, err := st.BuildAccessRulesApply(ctx)
	if err != nil {
		t.Fatalf("BuildAccessRulesApply: %v", err)
	}
	legacyApply := server.FilterAccessRulesForCapabilities(apply, `["snell.v1"]`)
	for _, r := range legacyApply.Rules {
		if r.MatchType == wire.AccessRuleMatchDomainRegex {
			t.Fatalf("legacy agent without %s must not receive domain_regex rule %+v", wire.CapAccessRuleDomainRegex, r)
		}
	}
	hasProto := false
	for _, r := range legacyApply.Rules {
		if r.MatchType == wire.AccessRuleMatchProtocol && r.Pattern == wire.SniffBitTorrent {
			hasProto = true
		}
	}
	if !hasProto {
		t.Fatal("legacy agent should still receive non-regex rules like protocol=bittorrent")
	}

	modernApply := server.FilterAccessRulesForCapabilities(apply, `["access_rule.domain_regex.v1"]`)
	if len(modernApply.Rules) != len(apply.Rules) {
		t.Fatalf("modern agent should receive all %d rules, got %d", len(apply.Rules), len(modernApply.Rules))
	}

	// 4. GET /api/access-rules reports unsupported_regex_nodes for connected old nodes
	oldNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "old-agent", Address: "203.0.113.10", TokenHash: "tok-old"})
	if err != nil {
		t.Fatalf("create old node: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, oldNode.ID, "1.0.1", `{}`, store.Now()); err != nil {
		t.Fatalf("hello old node: %v", err)
	}
	newNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "new-agent", Address: "203.0.113.11", TokenHash: "tok-new"})
	if err != nil {
		t.Fatalf("create new node: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, newNode.ID, "1.0.2", `{}`, store.Now()); err != nil {
		t.Fatalf("hello new node: %v", err)
	}
	if err := st.UpdateNodeCapabilities(ctx, newNode.ID, []string{wire.CapAccessRuleDomainRegex}); err != nil {
		t.Fatalf("caps new node: %v", err)
	}

	rrList := doV9BCJSONReq(t, srv, cookies, http.MethodGet, "/api/access-rules", nil)
	if rrList.Code != http.StatusOK {
		t.Fatalf("GET /api/access-rules: %d %s", rrList.Code, rrList.Body.String())
	}
	var listResp struct {
		Rules                 []store.AccessRule `json:"rules"`
		UnsupportedRegexNodes []struct {
			ID           int64  `json:"id"`
			Name         string `json:"name"`
			AgentVersion string `json:"agent_version"`
			Online       bool   `json:"online"`
		} `json:"unsupported_regex_nodes"`
	}
	if err := json.Unmarshal(rrList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list resp: %v", err)
	}
	if len(listResp.UnsupportedRegexNodes) != 1 || listResp.UnsupportedRegexNodes[0].ID != oldNode.ID {
		t.Fatalf("expected only old-agent in unsupported_regex_nodes, got %+v", listResp.UnsupportedRegexNodes)
	}
}
