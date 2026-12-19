package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestFindRandomFreePort_Matrix(t *testing.T) {
	// 1. 参数校验
	if _, err := FindRandomFreePort(nil, nil, "icmp", 1, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid network, got %v", err)
	}
	if _, err := FindRandomFreePort(nil, nil, "tcp", 0, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for count=0, got %v", err)
	}
	if _, err := FindRandomFreePort(nil, nil, "tcp", RandomPortMaxCount+1, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for count>max, got %v", err)
	}

	// 2. 填满除 [18000..18009] 外的所有 TCP 端口，验证必然找到 18000 且避开所有占用（含宿主机监听端口）
	ports := &NodePorts{
		TCP: []PortAllocation{
			{Start: RandomPortMin, End: 17999, Kind: "inbound", ItemID: 1},
			{Start: 18010, End: RandomPortMax, Kind: "forward", ItemID: 2},
		},
		UDP: []PortAllocation{
			{Start: 18000, End: 18004, Kind: "inbound_hop", ItemID: 3},
		},
	}
	// 纯 TCP 请求长度为 10 -> 忽略 UDP 占用，唯一空闲段为 18000..18009
	p, err := FindRandomFreePort(ports, nil, "tcp", 10, 0)
	if err != nil || p != 18000 {
		t.Fatalf("expected tcp free range start=18000, got port=%d err=%v", p, err)
	}
	// tcp+udp 请求长度为 5 -> 避开 UDP 18000..18004，唯一空闲段为 18005..18009
	p2, err := FindRandomFreePort(ports, nil, "tcp+udp", 5, 0)
	if err != nil || p2 != 18005 {
		t.Fatalf("expected tcp+udp free range start=18005, got port=%d err=%v", p2, err)
	}
	// tcp+udp 请求长度为 6 -> 无满足长度的连续空闲段，返回 ErrNoFreePort
	if _, err := FindRandomFreePort(ports, nil, "tcp+udp", 6, 0); !errors.Is(err, ErrNoFreePort) {
		t.Fatalf("expected ErrNoFreePort for tcp+udp count=6, got %v", err)
	}

	// 3. excludeInboundID 排除自身占用（含 inbound_hop / inbound_range）
	p3, err := FindRandomFreePort(ports, nil, "tcp+udp", 10, 3)
	if err != nil || p3 != 18000 {
		t.Fatalf("expected tcp+udp count=10 excluding inbound 3 to find 18000, got port=%d err=%v", p3, err)
	}

	// 4. 宿主机监听端口被避开
	hostPorts := []HostPortOccupancy{{Proto: "tcp", Port: 18005}}
	if _, err := FindRandomFreePort(ports, hostPorts, "tcp+udp", 5, 0); !errors.Is(err, ErrNoFreePort) {
		t.Fatalf("expected ErrNoFreePort when host listener occupies 18005, got %v", err)
	}

	// 5. 常见服务端口（如 27017 MongoDB）被避开
	onlyMongoOpen := &NodePorts{
		TCP: []PortAllocation{
			{Start: RandomPortMin, End: 27016, Kind: "inbound", ItemID: 10},
			{Start: 27018, End: RandomPortMax, Kind: "inbound", ItemID: 11},
		},
	}
	if _, err := FindRandomFreePort(onlyMongoOpen, nil, "tcp", 1, 0); !errors.Is(err, ErrNoFreePort) {
		t.Fatalf("expected common service port 27017 to be skipped, got %v", err)
	}
}

func TestInboundCreateSortAndReorder(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "inbsort.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo HK", Address: "198.51.100.10", TokenHash: "tok-demo-hk"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	makeInb := func(tag string, port int) Inbound {
		inb, err := st.CreateInboundWithSplit(ctx, Inbound{
			NodeID:       node.ID,
			Tag:          tag,
			Name:         tag,
			Protocol:     wire.ProtoVLESS,
			Listen:       "::",
			Port:         port,
			SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"none"}}`,
			Enabled:      true,
		}, nil)
		if err != nil {
			t.Fatalf("create inbound %s: %v", tag, err)
		}
		return inb
	}

	a := makeInb("demo-a", 15001)
	b := makeInb("demo-b", 15002)
	c := makeInb("demo-c", 15003)

	// 新建入站按 max+1 排在最后
	if !(a.Sort < b.Sort && b.Sort < c.Sort) {
		t.Fatalf("expected strictly increasing sort for created inbounds, got a=%d b=%d c=%d", a.Sort, b.Sort, c.Sort)
	}

	nodeBefore, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("get node before: %v", err)
	}

	// 顺序未变 -> changed=false，不改库
	changed, err := st.ReorderInbounds(ctx, node.ID, []int64{a.ID, b.ID, c.ID})
	if err != nil || changed {
		t.Fatalf("expected changed=false for identical order, got changed=%v err=%v", changed, err)
	}

	// 合法重排 -> changed=true, sort=1..3, revision 不变
	changed, err = st.ReorderInbounds(ctx, node.ID, []int64{c.ID, a.ID, b.ID})
	if err != nil || !changed {
		t.Fatalf("expected changed=true for reorder, got changed=%v err=%v", changed, err)
	}
	nodeAfter, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("get node after: %v", err)
	}
	if nodeAfter.Revision != nodeBefore.Revision {
		t.Fatalf("reorder must not bump node revision: before=%d after=%d", nodeBefore.Revision, nodeAfter.Revision)
	}

	list, err := st.ListInboundsByNode(ctx, node.ID)
	if err != nil || len(list) != 3 {
		t.Fatalf("list inbounds: len=%d err=%v", len(list), err)
	}
	if list[0].ID != c.ID || list[1].ID != a.ID || list[2].ID != b.ID {
		t.Fatalf("unexpected order after reorder: [%d,%d,%d]", list[0].ID, list[1].ID, list[2].ID)
	}
	if list[0].Sort != 1 || list[1].Sort != 2 || list[2].Sort != 3 {
		t.Fatalf("expected sort=1..3, got [%d,%d,%d]", list[0].Sort, list[1].Sort, list[2].Sort)
	}

	// 再新建一个入站应排到最后（sort=4）
	d := makeInb("demo-d", 15004)
	if d.Sort != 4 {
		t.Fatalf("expected newly created inbound sort=4, got %d", d.Sort)
	}

	// 集合变化（少了 d）-> ErrConflict
	if _, err := st.ReorderInbounds(ctx, node.ID, []int64{c.ID, a.ID, b.ID}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for stale inbound set, got %v", err)
	}
	// 重复 ID -> ErrInvalidInput
	if _, err := st.ReorderInbounds(ctx, node.ID, []int64{a.ID, a.ID, b.ID, c.ID}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for duplicate ids, got %v", err)
	}
	// 不存在的节点 -> ErrNotFound
	if _, err := st.ReorderInbounds(ctx, 99999, []int64{a.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing node, got %v", err)
	}
}
