package snell

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"zproxy/internal/wire"
)

func TestSnellAuditControllerDomainRegexAndHotReplace(t *testing.T) {
	ctx := context.Background()
	ctrl := NewAuditController(t.TempDir(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { ctrl.Close() })

	ctrl.SetAccessRules(ctx, wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{
				ID:        10,
				Name:      "迅雷与 P2P 下载",
				MatchType: wire.AccessRuleMatchDomainRegex,
				Pattern:   `(^|\.)(xunlei|tracker)(\.|$)`,
				Action:    wire.AccessRuleActionBlock,
				Priority:  1010,
				AllUsers:  true,
			},
		},
	})

	hooks := ctrl.buildDNSHooks(auditUserBinding{UserID: 7, Tag: "snell-v6"})
	if r, hit := hooks.domainCheck("www.xunlei.com."); !hit || r.ID != 10 {
		t.Fatalf("expected www.xunlei.com. to hit rule 10, got hit=%v r=%+v", hit, r)
	}
	if r, hit := hooks.domainCheck("tracker.example.org"); !hit || r.ID != 10 {
		t.Fatalf("expected tracker.example.org to hit rule 10, got hit=%v r=%+v", hit, r)
	}
	if r, hit := hooks.domainCheck("xunleix.com"); hit {
		t.Fatalf("expected xunleix.com not to hit, got %+v", r)
	}

	// Hot-replace with a new regex rule
	ctrl.SetAccessRules(ctx, wire.AccessRulesApply{
		Revision: 2,
		Rules: []wire.AccessRuleSpec{
			{
				ID:        11,
				Name:      "测速",
				MatchType: wire.AccessRuleMatchDomainRegex,
				Pattern:   `(^|\.)speedtest\.net$`,
				Action:    wire.AccessRuleActionBlock,
				Priority:  1040,
				AllUsers:  true,
			},
		},
	})
	if _, hit := hooks.domainCheck("www.xunlei.com"); hit {
		t.Fatal("expected old regex rule to be replaced")
	}
	if r, hit := hooks.domainCheck("www.speedtest.net"); !hit || r.ID != 11 {
		t.Fatalf("expected www.speedtest.net to hit rule 11, got hit=%v r=%+v", hit, r)
	}
}
