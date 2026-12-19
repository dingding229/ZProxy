package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"zproxy/internal/master/store"
)

func TestUpgradeStateNodeAPIs(t *testing.T) {
	srv, st := newInternalTestServer(t)
	ctx := t.Context()
	n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo HK", Address: "192.0.2.20", TokenHash: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(n.ID, 10)
	type fields struct {
		ID     int64  `json:"upgrade_id"`
		Target string `json:"upgrade_target_version"`
		State  string `json:"upgrade_state"`
	}
	check := func(want fields) {
		t.Helper()
		for _, list := range []bool{true, false} {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/api/nodes", nil)
			if list {
				srv.handleListNodes(rr, req)
			} else {
				req.SetPathValue("id", id)
				srv.handleGetNode(rr, req)
			}
			if rr.Code != 200 {
				t.Fatalf("list=%t status=%d", list, rr.Code)
			}
			var got fields
			if list {
				var resp struct {
					Nodes       []fields `json:"nodes"`
					BatchActive bool     `json:"batch_upgrade_active"`
				}
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || len(resp.Nodes) != 1 {
					t.Fatalf("list: %v count=%d", err, len(resp.Nodes))
				}
				if resp.BatchActive != srv.upgradeInFlight.Load() {
					t.Fatal("incorrect batch state")
				}
				got = resp.Nodes[0]
			} else if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("list=%t got %+v want %+v", list, got, want)
			}
		}
	}
	check(fields{})
	srv.upgradeInFlight.Store(true)
	for _, task := range []fields{{Target: "1.0.7", State: "succeeded"}, {Target: "1.0.8", State: "failed"}, {Target: "1.0.8", State: "pending"}} {
		u, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, "", n.ID, task.Target, task.State, "", "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if task.State != "pending" {
			if err := st.UpdateAgentUpgradeStateForInstance(ctx, "", u.ID, task.State, "", true); err != nil {
				t.Fatal(err)
			}
		}
		task.ID = u.ID
		check(task)
	}
}
