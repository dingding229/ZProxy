package subscription

import (
	"context"
	"encoding/base64"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestBuildNodesForUserSubNodesVisibilitySortAndUnion(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relay1Node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK1", Address: "2.2.2.2", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create relay1: %v", err)
	}
	relay2Node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "SG2", Address: "3.3.3.3", TokenHash: "h3"})
	if err != nil {
		t.Fatalf("create relay2: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "s5", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	r1, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: relay1Node.ID, Port: 28080, Name: "hk1"}})
	if err != nil {
		t.Fatalf("create r1: %v", err)
	}
	r2, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: relay2Node.ID, Port: 28081, Name: "sg2"}})
	if err != nil {
		t.Fatalf("create r2: %v", err)
	}

	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) != 3 {
		t.Fatalf("list sub_nodes: %v, len=%d", err, len(sns))
	}
	var directSN, r1SN, r2SN store.SubNode
	for _, sn := range sns {
		if sn.Kind == store.SubNodeKindDirect {
			directSN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == r1[0].ID {
			r1SN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == r2[0].ID {
			r2SN = sn
		}
	}

	user, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, SubToken: "tok", UUID: "u1", SocksUser: "a", SocksPass: "p"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 无套餐 -> 订阅为空
	nodes, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser no plan: %v", err)
	}
	if len(nodes) != 0 {
		t.Fatalf("expected 0 nodes for no-plan user, got %d", len(nodes))
	}

	// 两个套餐并集：p1 含 direct+r1，p2 含 r2
	p1, err := st.CreatePlan(ctx, store.Plan{Name: "P1", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{directSN.ID, r1SN.ID}})
	if err != nil {
		t.Fatalf("create p1: %v", err)
	}
	p2, err := st.CreatePlan(ctx, store.Plan{Name: "P2", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{r2SN.ID}})
	if err != nil {
		t.Fatalf("create p2: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: p1.ID}, time.UTC); err != nil {
		t.Fatalf("bind p1: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: p2.ID}, time.UTC); err != nil {
		t.Fatalf("bind p2: %v", err)
	}

	// 自定义排序：r2(5) -> direct(15) -> r1(25)
	if err := st.ReorderSubNodes(ctx, []store.SubNodeSortItem{
		{ID: r2SN.ID, Sort: 5},
		{ID: directSN.ID, Sort: 15},
		{ID: r1SN.ID, Sort: 25},
	}); err != nil {
		t.Fatalf("reorder: %v", err)
	}
	nodes, err = BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser union: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	if nodes[0].Server != "3.3.3.3" || nodes[1].Server != "1.1.1.1" || nodes[2].Server != "2.2.2.2" {
		t.Fatalf("unexpected subscription order: %q, %q, %q", nodes[0].Server, nodes[1].Server, nodes[2].Server)
	}

	// 隐藏 directSN -> 只输出 r2 和 r1
	hide := false
	if _, err := st.UpdateSubNode(ctx, directSN.ID, &hide, nil, nil); err != nil {
		t.Fatalf("hide direct: %v", err)
	}
	nodes, err = BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser hidden direct: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Server != "3.3.3.3" || nodes[1].Server != "2.2.2.2" {
		t.Fatalf("expected [3.3.3.3, 2.2.2.2] after hiding direct, got %+v", nodes)
	}
}

func TestSubNodeCustomNameRenderingAndDedup(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "subname.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	nLanding, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo SG", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE nodes SET country_code = 'SG' WHERE id = ?`, nLanding.ID); err != nil {
		t.Fatalf("set landing country: %v", err)
	}
	nRelay, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Tencent SH", Address: "2.2.2.2", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: nLanding.ID, Tag: "s5-sg", Name: "SG S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18080, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	r1, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: nRelay.ID, Port: 28081, Name: "r1"}})
	if err != nil {
		t.Fatalf("create r1: %v", err)
	}
	r2, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: nRelay.ID, Port: 28082, Name: "r2"}})
	if err != nil {
		t.Fatalf("create r2: %v", err)
	}
	fwd1, fwd2 := r1[0], r2[0]

	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) != 3 {
		t.Fatalf("list sub_nodes: %v len=%d", err, len(sns))
	}
	var directSN, relay1SN, relay2SN store.SubNode
	for _, sn := range sns {
		if sn.Kind == store.SubNodeKindDirect {
			directSN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == fwd1.ID {
			relay1SN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == fwd2.ID {
			relay2SN = sn
		}
	}

	// 1) 直连设占位符自定义名；2) 两条中转设相同字面自定义名（测试重名去重）
	customDirect := "{flag} VIP-{landing} ({protocol})"
	if _, err := st.UpdateSubNode(ctx, directSN.ID, nil, nil, &customDirect); err != nil {
		t.Fatalf("rename direct: %v", err)
	}
	sameName := "高速中转"
	if _, err := st.UpdateSubNode(ctx, relay1SN.ID, nil, nil, &sameName); err != nil {
		t.Fatalf("rename relay1: %v", err)
	}
	if _, err := st.UpdateSubNode(ctx, relay2SN.ID, nil, nil, &sameName); err != nil {
		t.Fatalf("rename relay2: %v", err)
	}

	user, err := st.CreateUser(ctx, store.User{Name: "bob", Enabled: true, SubToken: "tok-bob", UUID: "u-bob", SocksUser: "bob", SocksPass: "pass"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "all-sub", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1,
		SubNodeIDs: []int64{directSN.ID, relay1SN.ID, relay2SN.ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("assign plan: %v", err)
	}

	nodes, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	wantNames := []string{"🇸🇬 VIP-Demo SG (Socks5)", "高速中转", "高速中转 #2"}
	for i, want := range wantNames {
		if nodes[i].Name != want {
			t.Fatalf("node[%d].Name = %q, want %q", i, nodes[i].Name, want)
		}
	}

	// 验证 Clash 格式（反序列化 YAML 校验实际节点名与去重名）
	clashRes := Render(TargetClash, nodes)
	var clashDoc struct {
		Proxies []struct {
			Name string `yaml:"name"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(clashRes.Content), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v\n%s", err, clashRes.Content)
	}
	if len(clashDoc.Proxies) != len(wantNames) {
		t.Fatalf("expected %d clash proxies, got %d", len(wantNames), len(clashDoc.Proxies))
	}
	for i, want := range wantNames {
		if clashDoc.Proxies[i].Name != want {
			t.Fatalf("clash proxy[%d].Name = %q, want %q", i, clashDoc.Proxies[i].Name, want)
		}
	}

	// 验证通用 URI 格式（Base64 解码后校验每行 #fragment 还原出的节点名）
	uriRes := Render(TargetURI, nodes)
	rawURI, err := base64.StdEncoding.DecodeString(strings.TrimSpace(uriRes.Content))
	if err != nil {
		t.Fatalf("decode uri base64: %v", err)
	}
	uriLines := strings.Split(strings.TrimSpace(string(rawURI)), "\n")
	if len(uriLines) != len(wantNames) {
		t.Fatalf("expected %d uri lines, got %d: %s", len(wantNames), len(uriLines), string(rawURI))
	}
	for i, want := range wantNames {
		idx := strings.Index(uriLines[i], "#")
		if idx < 0 {
			t.Fatalf("uri line %d missing fragment: %s", i, uriLines[i])
		}
		frag, err := url.PathUnescape(uriLines[i][idx+1:])
		if err != nil {
			t.Fatalf("unescape fragment %q: %v", uriLines[i][idx+1:], err)
		}
		if frag != want {
			t.Fatalf("uri line[%d] fragment = %q, want %q", i, frag, want)
		}
	}

	// 验证 RenderSubNodeNames 对自定义占位符的渲染与订阅输出一致
	directUpdated, err := st.GetSubNode(ctx, directSN.ID)
	if err != nil {
		t.Fatalf("get direct sub_node: %v", err)
	}
	defName, dispName := RenderSubNodeNames(directUpdated, "", "")
	if defName != "🇸🇬 Demo SG | Socks5" || dispName != "🇸🇬 VIP-Demo SG (Socks5)" {
		t.Fatalf("RenderSubNodeNames = (%q, %q), want (%q, %q)", defName, dispName, "🇸🇬 Demo SG | Socks5", "🇸🇬 VIP-Demo SG (Socks5)")
	}

	// 清空直连自定义名后恢复默认模板渲染
	empty := ""
	if _, err := st.UpdateSubNode(ctx, directSN.ID, nil, nil, &empty); err != nil {
		t.Fatalf("reset direct: %v", err)
	}
	nodesAfter, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser after reset: %v", err)
	}
	if nodesAfter[0].Name != "🇸🇬 Demo SG | Socks5" {
		t.Fatalf("expected default template name after reset, got %q", nodesAfter[0].Name)
	}
}
