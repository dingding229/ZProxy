package store

import (
	"context"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestRelayForwardTargetHostPort(t *testing.T) {
	node := Node{
		Address:      "203.0.113.2",
		RelayAddress: "198.51.100.2",
	}
	nodeNoRelayAddr := Node{
		Address: "203.0.113.2",
	}

	cases := []struct {
		name            string
		node            Node
		fwd             Forward
		relayTargetHost string
		wantHost        string
		wantPort        int
	}{
		{
			name:            "priority1_explicit_relay_target_host_overrides_listen_and_node_addr",
			node:            node,
			fwd:             Forward{Listen: "203.0.113.10", Port: 20001, PublicPort: 30001},
			relayTargetHost: "203.0.113.99",
			wantHost:        "203.0.113.99",
			wantPort:        20001,
		},
		{
			name:            "priority1_explicit_ipv6_relay_target_host",
			node:            node,
			fwd:             Forward{Listen: "::", Port: 20001, PublicPort: 30001},
			relayTargetHost: "[2001:db8::55]",
			wantHost:        "2001:db8::55",
			wantPort:        20001,
		},
		{
			name:     "priority2_public_ipv4_listen_uses_listen_ip_and_port",
			node:     node,
			fwd:      Forward{Listen: "203.0.113.10", Port: 20001, PublicPort: 30001},
			wantHost: "203.0.113.10",
			wantPort: 20001,
		},
		{
			name:     "wildcard_ipv6_falls_back_to_relay_address",
			node:     node,
			fwd:      Forward{Listen: "::", Port: 20001, PublicPort: 30001},
			wantHost: "198.51.100.2",
			wantPort: 20001,
		},
		{
			name:     "bracketed_wildcard_ipv6_falls_back_to_node_address_and_public_port",
			node:     nodeNoRelayAddr,
			fwd:      Forward{Listen: "[::]", Port: 20001, PublicPort: 30001},
			wantHost: "203.0.113.2",
			wantPort: 30001,
		},
		{
			name:     "wildcard_ipv4_falls_back",
			node:     nodeNoRelayAddr,
			fwd:      Forward{Listen: "0.0.0.0", Port: 20001, PublicPort: 0},
			wantHost: "203.0.113.2",
			wantPort: 20001,
		},
		{
			name:     "empty_listen_falls_back",
			node:     nodeNoRelayAddr,
			fwd:      Forward{Listen: "", Port: 20001, PublicPort: 30001},
			wantHost: "203.0.113.2",
			wantPort: 30001,
		},
		{
			name:     "private_rfc1918_listen_falls_back",
			node:     node,
			fwd:      Forward{Listen: "10.0.0.5", Port: 20001, PublicPort: 30001},
			wantHost: "198.51.100.2",
			wantPort: 20001,
		},
		{
			name:     "private_172_listen_falls_back",
			node:     nodeNoRelayAddr,
			fwd:      Forward{Listen: "172.16.0.5", Port: 20001, PublicPort: 30001},
			wantHost: "203.0.113.2",
			wantPort: 30001,
		},
		{
			name:     "loopback_listen_falls_back",
			node:     nodeNoRelayAddr,
			fwd:      Forward{Listen: "127.0.0.1", Port: 20001},
			wantHost: "203.0.113.2",
			wantPort: 20001,
		},
		{
			name:     "link_local_listen_falls_back",
			node:     nodeNoRelayAddr,
			fwd:      Forward{Listen: "fe80::1", Port: 20001},
			wantHost: "203.0.113.2",
			wantPort: 20001,
		},
		{
			name:     "public_ipv6_listen_uses_listen_ip_and_port",
			node:     node,
			fwd:      Forward{Listen: "2001:db8::10", Port: 20001, PublicPort: 30001},
			wantHost: "2001:db8::10",
			wantPort: 20001,
		},
		{
			name:     "bracketed_public_ipv6_listen_uses_listen_ip_and_port",
			node:     node,
			fwd:      Forward{Listen: "[2001:db8::11]", Port: 20002, PublicPort: 30002},
			wantHost: "2001:db8::11",
			wantPort: 20002,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotHost, gotPort := RelayForwardTargetHostPort(tc.node, tc.fwd, tc.relayTargetHost)
			if gotHost != tc.wantHost || gotPort != tc.wantPort {
				t.Fatalf("RelayForwardTargetHostPort() = (%q, %d), want (%q, %d)",
					gotHost, gotPort, tc.wantHost, tc.wantPort)
			}
		})
	}
}

func TestUpdateUpstreamListenCascadesDownstreamTargetsAndReconcile(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "fwdhop.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "landing", Address: "198.51.100.10", TokenHash: "tok-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	nodeB, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "mid-B", Address: "203.0.113.2", TokenHash: "tok-b"})
	if err != nil {
		t.Fatalf("CreateNode nodeB: %v", err)
	}
	nodeA, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "entry-A", Address: "203.0.113.100", TokenHash: "tok-a"})
	if err != nil {
		t.Fatalf("CreateNode nodeA: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-land",
		Name:         "Landing",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	// B 监听 IP1=203.0.113.1（与节点地址 203.0.113.2 不同）
	createdB, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{{
		NodeID:      nodeB.ID,
		Port:        20001,
		Listen:      "203.0.113.1",
		SendThrough: "203.0.113.2",
		Name:        "hop-B",
	}})
	if err != nil {
		t.Fatalf("CreateRelayForwards B: %v", err)
	}
	fwdB := createdB[0]

	// A 指向 B：targets 应推导为 B 的 listen IP（203.0.113.1:20001）
	createdA, _, err := st.CreateChainedRelayForwards(ctx, fwdB.ID, []RelayCreateItem{{
		NodeID: nodeA.ID,
		Port:   21001,
		Name:   "hop-A",
	}})
	if err != nil {
		t.Fatalf("CreateChainedRelayForwards A: %v", err)
	}
	fwdA := createdA[0]
	if len(fwdA.Targets) != 1 || fwdA.Targets[0].Addr != "203.0.113.1:20001" {
		t.Fatalf("initial A targets = %+v, want [203.0.113.1:20001]", fwdA.Targets)
	}

	// 修改 B 的 listen -> 203.0.113.3，A 的 targets 应级联更新且 nodeA revision 递增
	nodeABefore, _ := st.GetNode(ctx, nodeA.ID)
	fwdB.Listen = "203.0.113.3"
	updatedB, affected, err := st.UpdateForwardWithCascade(ctx, fwdB, nil)
	if err != nil {
		t.Fatalf("UpdateForwardWithCascade B listen->.3: %v", err)
	}
	if len(affected) != 1 || affected[0] != nodeA.ID {
		t.Fatalf("affected downstream = %v, want [%d]", affected, nodeA.ID)
	}
	nodeAAfter, _ := st.GetNode(ctx, nodeA.ID)
	if nodeAAfter.Revision <= nodeABefore.Revision {
		t.Fatalf("expected nodeA revision to bump: before=%d after=%d", nodeABefore.Revision, nodeAAfter.Revision)
	}
	gotA, _ := st.GetForward(ctx, fwdA.ID)
	if len(gotA.Targets) != 1 || gotA.Targets[0].Addr != "203.0.113.3:20001" {
		t.Fatalf("cascaded A targets = %+v, want [203.0.113.3:20001]", gotA.Targets)
	}

	// 修改 B 的 listen -> ::（全地址），A 的 targets 回落到 nodeB.Address (203.0.113.2:20001)
	updatedB.Listen = "::"
	updatedB, _, err = st.UpdateForwardWithCascade(ctx, updatedB, nil)
	if err != nil {
		t.Fatalf("UpdateForwardWithCascade B listen->::: %v", err)
	}
	gotA, _ = st.GetForward(ctx, fwdA.ID)
	if len(gotA.Targets) != 1 || gotA.Targets[0].Addr != "203.0.113.2:20001" {
		t.Fatalf("fallback A targets = %+v, want [203.0.113.2:20001]", gotA.Targets)
	}

	// 修改 B 的 listen -> 公网 IPv6，A 的 targets 带方括号 [2001:db8::9]:20001
	updatedB.Listen = "2001:db8::9"
	updatedB, _, err = st.UpdateForwardWithCascade(ctx, updatedB, nil)
	if err != nil {
		t.Fatalf("UpdateForwardWithCascade B listen->ipv6: %v", err)
	}
	gotA, _ = st.GetForward(ctx, fwdA.ID)
	if len(gotA.Targets) != 1 || gotA.Targets[0].Addr != "[2001:db8::9]:20001" {
		t.Fatalf("ipv6 A targets = %+v, want [[2001:db8::9]:20001]", gotA.Targets)
	}

	// 模拟存量旧数据（A 的 targets 仍是旧的 nodeB.Address），验证启动幂等重算 ReconcileChainedForwardTargets
	if _, err := st.DB.ExecContext(ctx, `UPDATE forwards SET targets = ? WHERE id = ?`, `[{"addr":"203.0.113.2:20001","weight":1}]`, fwdA.ID); err != nil {
		t.Fatalf("seed legacy targets: %v", err)
	}
	revBeforeRec := func() int64 {
		n, _ := st.GetNode(ctx, nodeA.ID)
		return n.Revision
	}()
	nUpd, affNodes, err := st.ReconcileChainedForwardTargets(ctx)
	if err != nil {
		t.Fatalf("ReconcileChainedForwardTargets #1: %v", err)
	}
	if nUpd != 1 || len(affNodes) != 1 || affNodes[0] != nodeA.ID {
		t.Fatalf("reconcile #1 = (%d, %v), want (1, [%d])", nUpd, affNodes, nodeA.ID)
	}
	gotA, _ = st.GetForward(ctx, fwdA.ID)
	if len(gotA.Targets) != 1 || gotA.Targets[0].Addr != "[2001:db8::9]:20001" {
		t.Fatalf("reconciled A targets = %+v, want [[2001:db8::9]:20001]", gotA.Targets)
	}
	if n, _ := st.GetNode(ctx, nodeA.ID); n.Revision != revBeforeRec+1 {
		t.Fatalf("expected revision %d, got %d", revBeforeRec+1, n.Revision)
	}

	// 第二次调用应幂等（0 更新、不 bump revision）
	nUpd2, affNodes2, err := st.ReconcileChainedForwardTargets(ctx)
	if err != nil {
		t.Fatalf("ReconcileChainedForwardTargets #2: %v", err)
	}
	if nUpd2 != 0 || len(affNodes2) != 0 {
		t.Fatalf("reconcile #2 = (%d, %v), want (0, [])", nUpd2, affNodes2)
	}
}
