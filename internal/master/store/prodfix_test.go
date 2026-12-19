package store

import "testing"

func TestProdFixOldVersionResolution(t *testing.T) {
	ctx := t.Context()
	s := openPlansTestStore(t)
	n, err := s.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo HK", Address: "192.0.2.1", TokenHash: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateNodeHello(ctx, n.ID, "2", "{}", Now()); err != nil {
		t.Fatal(err)
	}
	old := Now() - 86401
	items := []ErrorLogUpsert{
		{Source: "master", MasterVersion: "1", Fingerprint: "old", LastAt: old},
		{Source: "master", MasterVersion: "2", Fingerprint: "same", LastAt: old},
		{Source: "master", MasterVersion: "1", Fingerprint: "fresh", LastAt: Now()},
		{Source: "agent", NodeID: n.ID, AgentVersion: "1", Fingerprint: "agent", LastAt: old},
		{Source: "agent", NodeID: n.ID, AgentVersion: "2", Fingerprint: "current", LastAt: old},
		{Source: "agent", NodeID: n.ID, Fingerprint: "unknown", LastAt: old},
	}
	for i := range items {
		items[i].FirstAt = items[i].LastAt
		items[i].Level = "error"
		items[i].Message = "demo"
	}
	ids, err := s.UpsertErrorLogs(ctx, items)
	if err != nil {
		t.Fatal(err)
	}
	now := Now()
	if count, e := s.OpsRepository().ResolveVersionIssuesAt(ctx, "2", now); e != nil || count != 0 {
		t.Fatal("resolved immediately on upgrade", count, e)
	}
	if count, e := s.OpsRepository().ResolveVersionIssuesAt(ctx, "2", now+86399); e != nil || count != 0 {
		t.Fatal("resolved before grace period", count, e)
	}
	items[2].LastAt = now + 86399
	if _, e := s.UpsertErrorLogs(ctx, items[2:3]); e != nil {
		t.Fatal(e)
	}
	if count, e := s.OpsRepository().ResolveVersionIssuesAt(ctx, "2", now+86400); e != nil || count != 2 {
		t.Fatalf("resolved=%d: %v", count, e)
	}
	rows, _, err := s.ListErrorLogs(ctx, ErrorLogFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[int64]ErrorLog)
	for _, row := range rows {
		byID[row.ID] = row
	}
	for i, r := range ids {
		v, ok := byID[r.ID]
		if !ok || (v.ResolutionReason == "old_version_24h") != (i == 0 || i == 3) {
			t.Fatal("unexpected resolution", i, v.ResolutionReason)
		}
	}
	if count, e := s.OpsRepository().CountUnresolvedErrors(ctx); e != nil || count != 4 {
		t.Fatal("badge count", count, e)
	}
	items[3].AgentVersion = "2"
	items[3].LastAt = Now()
	if _, err = s.UpsertErrorLogs(ctx, items[3:4]); err != nil {
		t.Fatal(err)
	}
	rows, _, err = s.ListErrorLogs(ctx, ErrorLogFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range rows {
		if v.ID == ids[3].ID && v.ResolvedAt == 0 && v.ResolutionReason == "" && v.AgentVersion == "2" {
			return
		}
	}
	t.Fatal("reopen failed")
}
