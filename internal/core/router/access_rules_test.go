package router

import (
	"testing"

	"zproxy/internal/wire"
)

func TestCompileAndMatchAccessRules(t *testing.T) {
	compiled := CompileAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "exact", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchDomain, Pattern: "bad.example.com", AllUsers: true},
			{ID: 2, Name: "suffix", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchDomainSuffix, Pattern: "ads.test", AllUsers: true},
			{ID: 3, Name: "keyword", Action: wire.AccessRuleActionLog, MatchType: wire.AccessRuleMatchDomainKeyword, Pattern: "tracker", AllUsers: false, UserIDs: []int64{42}},
			{ID: 4, Name: "cidr", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchIPCIDR, Pattern: "198.51.100.0/24", AllUsers: true},
			{ID: 5, Name: "port", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchPort, Pattern: "25,465,587,6881-6889", AllUsers: true},
			{ID: 6, Name: "proto", Action: wire.AccessRuleActionLog, MatchType: wire.AccessRuleMatchProtocol, Pattern: "bittorrent", AllUsers: true},
		},
	})
	if compiled == nil {
		t.Fatalf("expected compiled rules")
	}
	if !compiled.NeedsSniff() {
		t.Fatalf("expected NeedsSniff=true when domain/protocol rules exist")
	}

	// 1. domain exact
	if r, ok := compiled.Match(1, "bad.example.com", "", 443, ""); !ok || r.ID != 1 {
		t.Fatalf("exact domain match failed: ok=%v rule=%+v", ok, r)
	}
	if _, ok := compiled.Match(1, "sub.bad.example.com", "", 443, ""); ok {
		t.Fatalf("exact domain should not match subdomain")
	}

	// 2. domain suffix
	if r, ok := compiled.Match(1, "a.b.ads.test", "", 443, ""); !ok || r.ID != 2 {
		t.Fatalf("suffix match failed: ok=%v", ok)
	}
	if r, ok := compiled.Match(1, "ads.test", "", 80, ""); !ok || r.ID != 2 {
		t.Fatalf("suffix exact root match failed")
	}

	// 3. domain keyword with user scope
	if _, ok := compiled.Match(1, "my-tracker.org", "", 443, ""); ok {
		t.Fatalf("user-scoped rule should not match user 1")
	}
	if r, ok := compiled.Match(42, "my-tracker.org", "", 443, ""); !ok || r.ID != 3 || r.Action != wire.AccessRuleActionLog {
		t.Fatalf("user-scoped keyword rule should match user 42: ok=%v rule=%+v", ok, r)
	}

	// 4. ip_cidr
	if r, ok := compiled.Match(1, "", "198.51.100.23", 443, ""); !ok || r.ID != 4 {
		t.Fatalf("ip_cidr match failed")
	}

	// 5. port
	if r, ok := compiled.Match(1, "example.org", "", 25, ""); !ok || r.ID != 5 {
		t.Fatalf("port 25 match failed")
	}
	if r, ok := compiled.Match(1, "example.org", "", 6885, ""); !ok || r.ID != 5 {
		t.Fatalf("port range 6885 match failed")
	}

	// 6. protocol
	if r, ok := compiled.Match(1, "example.org", "", 443, "bittorrent"); !ok || r.ID != 6 {
		t.Fatalf("protocol match failed")
	}

	// 7. no match
	if _, ok := compiled.Match(1, "clean.example.org", "", 443, "tls"); ok {
		t.Fatalf("clean target should not match")
	}
}
