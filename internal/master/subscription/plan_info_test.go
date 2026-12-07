package subscription

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestSummarizeAndFormatUserInfoHeader(t *testing.T) {
	t.Run("no plans keeps M7 behavior", func(t *testing.T) {
		info := SummarizeUserPlans(nil)
		if info.HasPlans {
			t.Fatalf("expected HasPlans=false")
		}
		got := FormatUserInfoHeader(info, 123, 456)
		want := "upload=123; download=456; total=0"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("single finite expiring plan with extra_bytes and raw ratio split", func(t *testing.T) {
		info := SummarizeUserPlans([]store.UserPlan{
			{
				ID:         1,
				Status:     store.PlanStatusActive,
				QuotaBytes: 1000,
				ExtraBytes: 500,
				UsedBytes:  400,
				ExpiresAt:  1800000000,
			},
		})
		// raw ratio 1:3 -> upload=100, download=300 (sum=400)
		got := FormatUserInfoHeader(info, 1000, 3000)
		want := "upload=100; download=300; total=1500; expire=1800000000"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		// raw total 0 -> all counted bytes in download
		gotZeroRaw := FormatUserInfoHeader(info, 0, 0)
		wantZeroRaw := "upload=0; download=400; total=1500; expire=1800000000"
		if gotZeroRaw != wantZeroRaw {
			t.Fatalf("got %q, want %q", gotZeroRaw, wantZeroRaw)
		}
	})

	t.Run("multiple active plans: any unlimited omits total, max expire kept, inactive ignored", func(t *testing.T) {
		info := SummarizeUserPlans([]store.UserPlan{
			{
				ID:         1,
				Status:     store.PlanStatusActive,
				QuotaBytes: 1000,
				UsedBytes:  200,
				ExpiresAt:  1800000000,
			},
			{
				ID:         2,
				Status:     store.PlanStatusActive,
				QuotaBytes: 0, // unlimited
				UsedBytes:  300,
				ExpiresAt:  1850000000,
			},
			{
				ID:         3,
				Status:     store.PlanStatusExhausted, // ignored
				QuotaBytes: 9999,
				UsedBytes:  9999,
				ExpiresAt:  1999999999,
			},
		})
		got := FormatUserInfoHeader(info, 0, 0)
		want := "upload=0; download=500; expire=1850000000"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("all active plans permanent omits expire", func(t *testing.T) {
		info := SummarizeUserPlans([]store.UserPlan{
			{
				ID:         1,
				Status:     store.PlanStatusActive,
				QuotaBytes: 1000,
				UsedBytes:  100,
				ExpiresAt:  0,
			},
			{
				ID:         2,
				Status:     store.PlanStatusActive,
				QuotaBytes: 2000,
				UsedBytes:  50,
				ExpiresAt:  0,
			},
		})
		got := FormatUserInfoHeader(info, 0, 0)
		want := "upload=0; download=150; total=3000"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("all plans exhausted yields upload=0 download=0 total=0 without expire", func(t *testing.T) {
		info := SummarizeUserPlans([]store.UserPlan{
			{
				ID:         1,
				Status:     store.PlanStatusExhausted,
				QuotaBytes: 1000,
				UsedBytes:  1000,
				ExpiresAt:  1800000000,
			},
		})
		got := FormatUserInfoHeader(info, 500, 500)
		want := "upload=0; download=0; total=0"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestRenderPlanInfoNodesAllFormats(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	exp := time.Date(2027, 1, 15, 12, 0, 0, 0, loc).Unix()
	info := PlanInfo{
		HasPlans:    true,
		ActiveCount: 1,
		UsedBytes:   512 * 1024 * 1024,  // 0.5 GB
		TotalBytes:  10 * 1024 * 1024 * 1024, // 10 GB
		ExpireAt:    exp,
	}
	infoNodes := BuildPlanInfoNodes(info, loc)
	if len(infoNodes) != 2 {
		t.Fatalf("expected 2 info nodes, got %d", len(infoNodes))
	}
	if infoNodes[0].Name != "剩余流量：9.50 GB" || infoNodes[1].Name != "到期时间：2027-01-15" {
		t.Fatalf("unexpected info node names: %q, %q", infoNodes[0].Name, infoNodes[1].Name)
	}

	realNode := Node{
		Name:     "HK-1 · Socks5",
		Entry:    EntryDirect,
		Protocol: wire.ProtoSocks5,
		Combo:    ComboSocks5,
		Server:   "198.51.100.1",
		Port:     1080,
		Username: "u",
		Password: "p",
	}
	allNodes := append([]Node{realNode}, infoNodes...)

	// 1. Clash: info nodes in proxies and Proxy select, NOT in Auto url-test
	clashRes := Render(TargetClash, allNodes)
	var clashDoc struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(clashRes.Content), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v", err)
	}
	if len(clashDoc.Proxies) != 3 {
		t.Fatalf("clash expected 3 proxies (1 real + 2 info), got %d", len(clashDoc.Proxies))
	}
	for _, g := range clashDoc.ProxyGroups {
		if g.Name == "Auto" {
			for _, p := range g.Proxies {
				if strings.HasPrefix(p, "剩余流量") || strings.HasPrefix(p, "到期时间") {
					t.Fatalf("clash Auto url-test must not contain info node %q", p)
				}
			}
		}
		if g.Name == "Proxy" && len(g.Proxies) != 4 {
			t.Fatalf("clash Proxy select expected [Auto, real, info1, info2], got %v", g.Proxies)
		}
	}

	// 2. sing-box: info nodes in outbounds and proxy selector, NOT in auto urltest
	sbRes := Render(TargetSingBox, allNodes)
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbRes.Content), &sbDoc); err != nil {
		t.Fatalf("unmarshal singbox json: %v", err)
	}
	foundInfoOB := 0
	for _, ob := range sbDoc.Outbounds {
		tag, _ := ob["tag"].(string)
		if tag == "auto" {
			members, _ := ob["outbounds"].([]any)
			if len(members) != 1 || members[0] != realNode.Name {
				t.Fatalf("sing-box auto urltest must contain only real node, got %v", members)
			}
		}
		if strings.HasPrefix(tag, "剩余流量") || strings.HasPrefix(tag, "到期时间") {
			foundInfoOB++
		}
	}
	if foundInfoOB != 2 {
		t.Fatalf("sing-box expected 2 info outbounds, got %d", foundInfoOB)
	}

	// 3. Surge: info nodes in [Proxy] and Proxy=select, NOT in Auto=url-test
	surgeRes := Render(TargetSurge, allNodes)
	if !strings.Contains(surgeRes.Content, "剩余流量：9.50 GB = ss, 127.0.0.1, 1") {
		t.Fatalf("surge missing traffic info node:\n%s", surgeRes.Content)
	}
	for _, line := range strings.Split(surgeRes.Content, "\n") {
		if strings.HasPrefix(line, "Auto = url-test,") && strings.Contains(line, "剩余流量") {
			t.Fatalf("surge Auto group must not include info node: %s", line)
		}
	}

	// 4. URI: renders ss:// placeholder lines
	uriLines := RenderURILines(TargetURI, allNodes)
	if len(uriLines) != 3 {
		t.Fatalf("uri expected 3 lines, got %d: %v", len(uriLines), uriLines)
	}
	if !strings.HasPrefix(uriLines[1], "ss://") || !strings.Contains(uriLines[1], "@127.0.0.1:1#") {
		t.Fatalf("unexpected info URI line: %q", uriLines[1])
	}

	// 5. Exhausted (ActiveCount == 0) with no real nodes
	exhaustedInfo := BuildPlanInfoNodes(PlanInfo{HasPlans: true, ActiveCount: 0}, loc)
	if len(exhaustedInfo) != 1 || !strings.Contains(exhaustedInfo[0].Name, "无可用套餐") {
		t.Fatalf("unexpected exhausted info nodes: %+v", exhaustedInfo)
	}
	clashEmpty := Render(TargetClash, exhaustedInfo)
	if !strings.Contains(clashEmpty.Content, "无可用套餐") || strings.Contains(clashEmpty.Content, "url-test") {
		t.Fatalf("unexpected exhausted clash output:\n%s", clashEmpty.Content)
	}
}
