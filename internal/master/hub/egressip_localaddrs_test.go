package hub

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestHandleReportedLocalAddrsEmptySnapshotVsUnsupported(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok-n1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	h := New(st, nil)
	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
	}

	// 1. 新端上报非空本机地址列表
	sess.handleReportedLocalAddrs([]wire.LocalAddr{
		{IP: "203.0.113.10", Iface: "eth0", Family: "ipv4", Scope: "public"},
	}, true)
	got, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if addrs := store.ParseNodeLocalAddrs(got.LocalAddrsJSON); len(addrs) != 1 || addrs[0].IP != "203.0.113.10" {
		t.Fatalf("expected 1 stored local_addr, got %s", got.LocalAddrsJSON)
	}

	// 2. 旧端或采集失败（reported=false, raw=nil）不得清空已存地址
	sess.handleReportedLocalAddrs(nil, false)
	got, err = st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("GetNode after unsupported: %v", err)
	}
	if addrs := store.ParseNodeLocalAddrs(got.LocalAddrsJSON); len(addrs) != 1 || addrs[0].IP != "203.0.113.10" {
		t.Fatalf("unsupported/failed report must not clear stored local_addrs, got %s", got.LocalAddrsJSON)
	}

	// 3. 支持上报的新端采集到空快照（reported=true, raw=[]）应清空已存地址为 "[]"
	sess.handleReportedLocalAddrs([]wire.LocalAddr{}, true)
	got, err = st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("GetNode after empty snapshot: %v", err)
	}
	var parsed []wire.LocalAddr
	if err := json.Unmarshal([]byte(got.LocalAddrsJSON), &parsed); err != nil {
		t.Fatalf("unmarshal local_addrs_json %q: %v", got.LocalAddrsJSON, err)
	}
	if len(parsed) != 0 {
		t.Fatalf("expected empty local_addrs after empty snapshot, got %s", got.LocalAddrsJSON)
	}
}
