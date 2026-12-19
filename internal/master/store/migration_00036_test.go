package store_test

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestNR1NodeCountryCodeAndAtomicInboundRename(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/nr1.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// 1. Default country_code is empty string; CreateNodeWithRegion persists country_code
	nDefault, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "AutoNode", Address: "203.0.113.1", TokenHash: "hash-nr1-auto"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if nDefault.CountryCode != "" {
		t.Fatalf("expected empty default country_code, got %q", nDefault.CountryCode)
	}

	nJP, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "TokyoNode", Address: "203.0.113.2", CountryCode: "JP", TokenHash: "hash-nr1-jp"})
	if err != nil {
		t.Fatalf("CreateNodeWithRegion: %v", err)
	}
	if nJP.CountryCode != "JP" {
		t.Fatalf("expected country_code=JP, got %q", nJP.CountryCode)
	}
	gotJP, err := st.GetNode(ctx, nJP.ID)
	if err != nil || gotJP.CountryCode != "JP" {
		t.Fatalf("GetNode country_code=%q err=%v", gotJP.CountryCode, err)
	}

	// 2. UpdateNodeWithRelayAndRegion atomically updates country_code + inbound name + config_history
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: nJP.ID, Tag: "snell-1", Name: "🇯🇵 TokyoNode | Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0, SettingsJSON: `{"version":6,"mode":"default","port_range_start":30000,"port_range_end":30005}`,
		Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	updated, _, renamed, err := st.UpdateNodeConfigTxWithRegion(ctx, nJP.ID, nJP.Name, nJP.Address, nJP.RelayAddress, nJP.EgressIPs, "SG", nJP.Enabled, nJP.Sort, nJP.RouteSetID, store.NodeQuotaConfig{}, func(oldNode, newNode store.Node, inbounds []store.Inbound) []store.InboundNameUpdate {
		if oldNode.CountryCode != "JP" || newNode.CountryCode != "SG" {
			t.Errorf("unexpected old/new country_code: %q -> %q", oldNode.CountryCode, newNode.CountryCode)
		}
		var out []store.InboundNameUpdate
		for _, ib := range inbounds {
			if ib.ID == inb.ID {
				out = append(out, store.InboundNameUpdate{InboundID: ib.ID, NewName: "🇸🇬 TokyoNode | Snell"})
			}
		}
		return out
	})
	if err != nil {
		t.Fatalf("UpdateNodeWithRelayAndRegion: %v", err)
	}
	if updated.CountryCode != "SG" || renamed != 1 {
		t.Fatalf("expected country_code=SG renamed=1, got %q %d", updated.CountryCode, renamed)
	}
	gotInb, err := st.GetInbound(ctx, inb.ID)
	if err != nil || gotInb.Name != "🇸🇬 TokyoNode | Snell" {
		t.Fatalf("expected renamed inbound, got %q err=%v", gotInb.Name, err)
	}

	// 3. Verify node & inbound config_history both recorded in the same update
	nodeHist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(nJP.ID, 10),
		Limit:      10,
	})
	if err != nil || len(nodeHist) < 2 {
		t.Fatalf("expected >=2 node history entries, got %d err=%v", len(nodeHist), err)
	}
	var beforeSnap, afterSnap store.NodeSnapshot
	_ = json.Unmarshal([]byte(nodeHist[0].BeforeJSON), &beforeSnap)
	_ = json.Unmarshal([]byte(nodeHist[0].AfterJSON), &afterSnap)
	if beforeSnap.CountryCode != "JP" || afterSnap.CountryCode != "SG" {
		t.Fatalf("node history snapshot country_code mismatch: %q -> %q", beforeSnap.CountryCode, afterSnap.CountryCode)
	}

	inbHist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "inbound",
		ObjectID:   strconv.FormatInt(inb.ID, 10),
		Limit:      10,
	})
	if err != nil || len(inbHist) < 2 {
		t.Fatalf("expected >=2 inbound history entries, got %d err=%v", len(inbHist), err)
	}
	if inbHist[0].Action != store.HistoryActionUpdate {
		t.Fatalf("expected latest inbound history action=update, got %q", inbHist[0].Action)
	}
}
