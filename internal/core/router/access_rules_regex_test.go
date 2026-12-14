package router

import (
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestCompileAccessDomainRegexValidation(t *testing.T) {
	if _, err := CompileAccessDomainRegex(""); err == nil {
		t.Fatal("expected error for empty regex")
	}
	if _, err := CompileAccessDomainRegex("   "); err == nil {
		t.Fatal("expected error for whitespace-only regex")
	}
	if _, err := CompileAccessDomainRegex(strings.Repeat("a", MaxAccessDomainRegexLen+1)); err == nil {
		t.Fatal("expected error for over-length regex")
	}
	if _, err := CompileAccessDomainRegex("[unclosed"); err == nil {
		t.Fatal("expected error for invalid RE2 syntax")
	}
	if _, err := CompileAccessDomainRegex(`(?<=foo)bar`); err == nil {
		t.Fatal("expected error for unsupported RE2 lookbehind")
	}
	re, err := CompileAccessDomainRegex(`(^|\.)(xunlei|thunder)(\.|$)`)
	if err != nil {
		t.Fatalf("unexpected compile error: %v", err)
	}
	if !re.MatchString("WWW.XUNLEI.COM") {
		t.Fatal("expected case-insensitive match")
	}
}

func TestDefaultAuditRegexRulesMatchAndNonMatch(t *testing.T) {
	defaultRules := []wire.AccessRuleSpec{
		{
			ID:        100,
			Name:      "BT/P2P 特征",
			MatchType: wire.AccessRuleMatchDomainRegex,
			Pattern:   `(BitTorrent|torrent|peer_id=|info_hash|get_peers|find_node|announce_peer|announce\.php\?passkey=)`,
			Action:    wire.AccessRuleActionBlock,
			Priority:  1000,
			AllUsers:  true,
		},
		{
			ID:        101,
			Name:      "迅雷与 P2P 下载",
			MatchType: wire.AccessRuleMatchDomainRegex,
			Pattern:   `(^|\.)(xunlei|thunder|sandai|00cdn|88cdn|p2p|ed2k|magnet|tracker|bttrack)(\.|$)`,
			Action:    wire.AccessRuleActionBlock,
			Priority:  1010,
			AllUsers:  true,
		},
		{
			ID:        102,
			Name:      "敏感站点",
			MatchType: wire.AccessRuleMatchDomainRegex,
			Pattern:   `(^|\.)(minghui|epochtimes|ntdtv|soundofhope|falundafa|zhengjian|dajiyuan|tuidang|shenyun|ganjingworld|aboluowang|secretchina|bannedbook|pincong|mohu|rfa|voachinese|chinadigitaltimes|boxun|creaders|dongtaiwang|wujieliulan|edoors|renminbao|kanzhongguo)\.(org|com|net|rocks|cc|tv)`,
			Action:    wire.AccessRuleActionBlock,
			Priority:  1020,
			AllUsers:  true,
		},
		{
			ID:        103,
			Name:      "矿池",
			MatchType: wire.AccessRuleMatchDomainRegex,
			Pattern:   `(^|\.)(mining|miner|hashvault|nanopool|f2pool|antpool|nicehash|minexmr|supportxmr)(\.|$)`,
			Action:    wire.AccessRuleActionBlock,
			Priority:  1030,
			AllUsers:  true,
		},
		{
			ID:        104,
			Name:      "安全软件与测速",
			MatchType: wire.AccessRuleMatchDomainRegex,
			Pattern:   `(^|\.)(360\.cn|360safe\.com|qihoo\.com|guanjia\.qq\.com|speedtest\.net|fast\.com)(\.|$)`,
			Action:    wire.AccessRuleActionBlock,
			Priority:  1040,
			AllUsers:  true,
		},
		{
			ID:        105,
			Name:      "BitTorrent 协议",
			MatchType: wire.AccessRuleMatchProtocol,
			Pattern:   wire.SniffBitTorrent,
			Action:    wire.AccessRuleActionBlock,
			Priority:  1050,
			AllUsers:  true,
		},
	}

	compiled := CompileAccessRules(wire.AccessRulesApply{Revision: 1, Rules: defaultRules})
	if compiled == nil {
		t.Fatal("expected non-nil CompiledAccessRules")
	}
	if !compiled.NeedsSniff() {
		t.Fatal("expected NeedsSniff=true for domain_regex rules")
	}

	cases := []struct {
		domain string
		wantID int64 // 0 means no match
	}{
		// 常见合法域名反例（B01：去除过宽的 protocol/pool 后不得误拦截）
		{"protocolbuffers.github.io", 0},
		{"pool.ntp.org", 0},
		{"cn.pool.ntp.org", 0},
		{"github.com", 0},
		{"google.com", 0},

		// Rule 100: BT/P2P 特征
		{"BitTorrent.example.com", 100},
		{"dl.torrent.org.", 100},
		{"example.com", 0},

		// Rule 101: 迅雷与 P2P 下载
		{"xunlei.com", 101},
		{"www.xunlei.com", 101},
		{"WWW.XUNLEI.COM.", 101},
		{"tracker.example.com", 101},
		{"tracker.example.org", 101},
		{"dl.thunder.net", 101},
		{"xunleix.com", 0},
		{"mytracker.example.org", 0},

		// Rule 102: 敏感站点
		{"epochtimes.com", 102},
		{"www.epochtimes.com", 102},
		{"news.rfa.org", 102},
		{"epochtimes.example.com", 0},

		// Rule 103: 矿池
		{"f2pool.com", 103},
		{"stratum.f2pool.com", 103},
		{"nanopool.org", 103},
		{"xmr.nanopool.org", 103},
		{"mining.example.net", 103},
		{"carpool.example.net", 0},

		// Rule 104: 安全软件与测速
		{"speedtest.net", 104},
		{"www.speedtest.net", 104},
		{"fast.com", 104},
		{"www.360.cn", 104},
		{"guanjia.qq.com", 104},
		{"fastcompany.com", 0},
		{"my360.cn", 0},
	}

	for _, tc := range cases {
		got, ok := compiled.Match(1, tc.domain, "", 443, "")
		if tc.wantID == 0 {
			if ok {
				t.Errorf("domain %q: expected no match, got rule %d (%s)", tc.domain, got.ID, got.Name)
			}
			continue
		}
		if !ok || got.ID != tc.wantID {
			t.Errorf("domain %q: expected rule %d, got ok=%v rule=%+v", tc.domain, tc.wantID, ok, got)
		}
	}
}

func TestCompileAccessRulesSkipsSingleInvalidRegex(t *testing.T) {
	compiled := CompileAccessRules(wire.AccessRulesApply{
		Revision: 2,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "bad", MatchType: wire.AccessRuleMatchDomainRegex, Pattern: "[broken", Action: wire.AccessRuleActionBlock, AllUsers: true},
			{ID: 2, Name: "good", MatchType: wire.AccessRuleMatchDomainRegex, Pattern: `(^|\.)xunlei\.com$`, Action: wire.AccessRuleActionBlock, AllUsers: true},
		},
	})
	if compiled == nil {
		t.Fatal("expected valid sibling rule to remain active")
	}
	r, ok := compiled.Match(1, "www.xunlei.com", "", 443, "")
	if !ok || r.ID != 2 {
		t.Fatalf("expected rule 2 to match, got ok=%v r=%+v", ok, r)
	}
}

func TestMatchPreSniffBlockDefersForHigherPriorityRegexLogRule(t *testing.T) {
	compiled := CompileAccessRules(wire.AccessRulesApply{
		Revision: 3,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "log-regex", MatchType: wire.AccessRuleMatchDomainRegex, Pattern: `(^|\.)allowed\.test$`, Action: wire.AccessRuleActionLog, Priority: 10, AllUsers: true},
			{ID: 2, Name: "block-port", MatchType: wire.AccessRuleMatchPort, Pattern: "443", Action: wire.AccessRuleActionBlock, Priority: 20, AllUsers: true},
		},
	})
	// Raw IP target (dom=="") must defer pre-sniff block because sniffed SNI might hit higher-priority regex log rule.
	if r, blocked := compiled.MatchPreSniffBlock(1, "", "203.0.113.10", 443); blocked {
		t.Fatalf("expected pre-sniff block to defer, got %+v", r)
	}
}
