package store

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestDefaultAuditRulesMigrationAndIdempotency(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "default_audit_rules.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	rules, err := st.ListAccessRules(ctx)
	if err != nil {
		t.Fatalf("ListAccessRules: %v", err)
	}

	want := map[string]struct {
		matchType string
		pattern   string
	}{
		"BT/P2P 特征":     {wire.AccessRuleMatchDomainRegex, `(BitTorrent|torrent|peer_id=|info_hash|get_peers|find_node|announce_peer|announce\.php\?passkey=)`},
		"迅雷与 P2P 下载":    {wire.AccessRuleMatchDomainRegex, `(^|\.)(xunlei|thunder|sandai|00cdn|88cdn|p2p|ed2k|magnet|tracker|bttrack)(\.|$)`},
		"敏感站点":          {wire.AccessRuleMatchDomainRegex, `(^|\.)(minghui|epochtimes|ntdtv|soundofhope|falundafa|zhengjian|dajiyuan|tuidang|shenyun|ganjingworld|aboluowang|secretchina|bannedbook|pincong|mohu|rfa|voachinese|chinadigitaltimes|boxun|creaders|dongtaiwang|wujieliulan|edoors|renminbao|kanzhongguo)\.(org|com|net|rocks|cc|tv)`},
		"矿池":            {wire.AccessRuleMatchDomainRegex, `(^|\.)(mining|miner|hashvault|nanopool|f2pool|antpool|nicehash|minexmr|supportxmr)(\.|$)`},
		"安全软件与测速":       {wire.AccessRuleMatchDomainRegex, `(^|\.)(360\.cn|360safe\.com|qihoo\.com|guanjia\.qq\.com|speedtest\.net|fast\.com)(\.|$)`},
		"BitTorrent 协议": {wire.AccessRuleMatchProtocol, wire.SniffBitTorrent},
	}

	if len(rules) != len(want) {
		t.Fatalf("expected %d default audit rules, got %d: %+v", len(want), len(rules), rules)
	}

	seen := make(map[string]AccessRule, len(rules))
	for _, r := range rules {
		w, ok := want[r.Name]
		if !ok {
			t.Fatalf("unexpected default rule %q", r.Name)
		}
		if r.MatchType != w.matchType || r.Pattern != w.pattern {
			t.Fatalf("rule %q mismatch: got (%s, %s), want (%s, %s)", r.Name, r.MatchType, r.Pattern, w.matchType, w.pattern)
		}
		if r.ScopeType != wire.AccessRuleScopeGlobal || r.ScopeID != 0 || r.Action != wire.AccessRuleActionBlock || !r.Enabled {
			t.Fatalf("rule %q attributes mismatch: %+v", r.Name, r)
		}
		if r.Priority < 1000 {
			t.Fatalf("rule %q priority should be >= 1000, got %d", r.Name, r.Priority)
		}
		if r.Remark != "内置默认审计规则" {
			t.Fatalf("rule %q remark mismatch: %q", r.Name, r.Remark)
		}
		seen[r.Name] = r
	}

	// 验证迁移写入的实际正则对常见合法域名无误拦截（B01）且正例仍命中
	type compiledRule struct {
		name string
		re   *regexp.Regexp
	}
	var regexRules []compiledRule
	for _, r := range rules {
		if r.MatchType != wire.AccessRuleMatchDomainRegex {
			continue
		}
		re, err := regexp.Compile("(?i)" + r.Pattern)
		if err != nil {
			t.Fatalf("compile migrated rule %q: %v", r.Name, err)
		}
		regexRules = append(regexRules, compiledRule{name: r.Name, re: re})
	}
	matchMigrated := func(host string) (string, bool) {
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		for _, cr := range regexRules {
			if cr.re.MatchString(dom) {
				return cr.name, true
			}
		}
		return "", false
	}
	for _, benign := range []string{
		"protocolbuffers.github.io",
		"pool.ntp.org",
		"cn.pool.ntp.org",
		"github.com",
		"google.com",
	} {
		if name, hit := matchMigrated(benign); hit {
			t.Fatalf("benign domain %q should not match any default rule, but matched %q", benign, name)
		}
	}
	for _, tc := range []struct {
		host     string
		wantName string
	}{
		{"tracker.example.com", "迅雷与 P2P 下载"},
		{"f2pool.com", "矿池"},
		{"nanopool.org", "矿池"},
		{"xunlei.com", "迅雷与 P2P 下载"},
		{"BitTorrent.example.com", "BT/P2P 特征"},
		{"epochtimes.com", "敏感站点"},
		{"speedtest.net", "安全软件与测速"},
	} {
		if name, hit := matchMigrated(tc.host); !hit || name != tc.wantName {
			t.Fatalf("expected %q to match %q, got hit=%v name=%q", tc.host, tc.wantName, hit, name)
		}
	}

	// Idempotent insert check: re-running the same WHERE NOT EXISTS guard must not duplicate.
	_, err = st.DB.ExecContext(ctx, `
		INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
		SELECT '迅雷与 P2P 下载', 'domain_regex', '(^|\.)(xunlei|thunder|sandai|00cdn|88cdn|p2p|ed2k|magnet|tracker|bttrack)(\.|$)', 'block', 'global', 0, 1010, 1, '内置默认审计规则', 1, 1
		WHERE NOT EXISTS (
			SELECT 1 FROM access_rules
			WHERE name = '迅雷与 P2P 下载'
			  AND pattern = '(^|\.)(xunlei|thunder|sandai|00cdn|88cdn|p2p|ed2k|magnet|tracker|bttrack)(\.|$)'
		)
	`)
	if err != nil {
		t.Fatalf("idempotent insert failed: %v", err)
	}
	rulesAfter, err := st.ListAccessRules(ctx)
	if err != nil {
		t.Fatalf("ListAccessRules after idempotent insert: %v", err)
	}
	if len(rulesAfter) != len(want) {
		t.Fatalf("expected still %d rules after idempotent insert, got %d", len(want), len(rulesAfter))
	}

	// Deleting a default rule and reopening DB must NOT re-insert it.
	if err := st.DeleteAccessRule(ctx, seen["矿池"].ID); err != nil {
		t.Fatalf("delete default rule: %v", err)
	}
	st.Close()

	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	rulesReopen, err := st2.ListAccessRules(ctx)
	if err != nil {
		t.Fatalf("ListAccessRules after reopen: %v", err)
	}
	if len(rulesReopen) != len(want)-1 {
		t.Fatalf("expected deleted default rule to stay deleted after reopen (%d rules), got %d", len(want)-1, len(rulesReopen))
	}
}
