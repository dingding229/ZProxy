package configbuild

import (
	"context"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestChainedForwardConfigBuildUsesUpstreamListenIP(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cfg-fwdhop.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "landing", Address: "198.51.100.10", TokenHash: "tok-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	nodeB, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "mid-B", Address: "203.0.113.2", TokenHash: "tok-b"})
	if err != nil {
		t.Fatalf("CreateNode nodeB: %v", err)
	}
	nodeA, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "entry-A", Address: "203.0.113.100", TokenHash: "tok-a"})
	if err != nil {
		t.Fatalf("CreateNode nodeA: %v", err)
	}

	// 1. 单端口链式转发：B 监听 IP1=203.0.113.1，节点地址是 IP2=203.0.113.2
	inbSingle, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-single",
		Name:         "Single",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound single: %v", err)
	}
	bSingle, _, err := st.CreateRelayForwards(ctx, inbSingle.ID, []store.RelayCreateItem{{
		NodeID: nodeB.ID,
		Port:   20001,
		Listen: "203.0.113.1",
		Name:   "B-single",
	}})
	if err != nil {
		t.Fatalf("CreateRelayForwards B-single: %v", err)
	}
	if _, _, err := st.CreateChainedRelayForwards(ctx, bSingle[0].ID, []store.RelayCreateItem{{
		NodeID: nodeA.ID,
		Port:   21001,
		Name:   "A-single",
	}}); err != nil {
		t.Fatalf("CreateChainedRelayForwards A-single: %v", err)
	}

	// 2. 端口范围（Snell）链式转发：configbuild.loadRelayLandingsForForwards 实时推导上游地址
	inbRange, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-snell",
		Name:         "SnellRange",
		Protocol:     wire.ProtoSnell,
		Listen:       "::",
		Port:         30000,
		SettingsJSON: `{"port_range_start":30000,"port_range_end":30005}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound snell: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bRange, _, err := st.CreateRelayForwards(ctx, inbRange.ID, []store.RelayCreateItem{{
		NodeID: nodeB.ID,
		Port:   40000,
		Listen: "203.0.113.1",
		Name:   "B-range",
	}})
	if err != nil {
		t.Fatalf("CreateRelayForwards B-range: %v", err)
	}
	if _, _, err := st.CreateChainedRelayForwards(ctx, bRange[0].ID, []store.RelayCreateItem{{
		NodeID: nodeA.ID,
		Port:   41000,
		Name:   "A-range",
	}}); err != nil {
		t.Fatalf("CreateChainedRelayForwards A-range: %v", err)
	}

	// 创建套餐并绑定全部订阅节点（确保 LoadPlanAccessForNode 放行 alice）
	allSNs, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("ListSubNodes: %v", err)
	}
	var allSNIDs []int64
	for _, sn := range allSNs {
		allSNIDs = append(allSNIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name:       "p1",
		PeriodKind: store.PeriodNone,
		CountMode:  store.CountModeBoth,
		Multiplier: 1,
		SubNodeIDs: allSNIDs,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u.ID,
		PlanID: plan.ID,
	}, nil); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}
	if _, err := st.ReconcileAllRangeInboundUserPorts(ctx); err != nil {
		t.Fatalf("SyncInboundUserPorts: %v", err)
	}
	upMap, err := st.ListUserPortsByNode(ctx, landing.ID)
	if err != nil {
		t.Fatalf("ListUserPortsByNode: %v", err)
	}
	aliceLandingPort := upMap[inbRange.ID][u.ID]
	if aliceLandingPort < 30000 || aliceLandingPort > 30005 {
		t.Fatalf("unexpected alice snell port: %d", aliceLandingPort)
	}
	offset := aliceLandingPort - 30000

	cfgA, err := BuildForNode(ctx, st, nodeA.ID)
	if err != nil {
		t.Fatalf("BuildForNode A: %v", err)
	}

	var sawSingle, sawRange bool
	for _, f := range cfgA.Forwards {
		if f.Port == 21001 {
			sawSingle = true
			if len(f.Targets) != 1 || f.Targets[0].Addr != "203.0.113.1:20001" {
				t.Fatalf("single chained forward target = %+v, want 203.0.113.1:20001", f.Targets)
			}
		}
		if f.Port == 41000+offset {
			sawRange = true
			wantAddr := "203.0.113.1:" + strconvItoa(40000+offset)
			if len(f.Targets) != 1 || f.Targets[0].Addr != wantAddr {
				t.Fatalf("range chained forward target = %+v, want %s", f.Targets, wantAddr)
			}
		}
	}
	if !sawSingle || !sawRange {
		t.Fatalf("missing expected forwards in cfgA: sawSingle=%v sawRange=%v forwards=%+v", sawSingle, sawRange, cfgA.Forwards)
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
