package store

import "testing"

func TestProdFixOldVersionResolution(t *testing.T) {
	ctx := t.Context()
	s := openPlansTestStore(t)
	n, err := s.CreateNode(ctx, "Demo HK", "192.0.2.1", "demo")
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
	if count, e := s.resolveVersionIssuesAt(ctx, "2", now); e != nil || count != 0 {
		t.Fatal("resolved immediately on upgrade", count, e)
	}
	if count, e := s.resolveVersionIssuesAt(ctx, "2", now+86399); e != nil || count != 0 {
		t.Fatal("resolved before grace period", count, e)
	}
	items[2].LastAt = now + 86399
	if _, e := s.UpsertErrorLogs(ctx, items[2:3]); e != nil {
		t.Fatal(e)
	}
	if count, e := s.resolveVersionIssuesAt(ctx, "2", now+86400); e != nil || count != 2 {
		t.Fatalf("resolved=%d: %v", count, e)
	}
	for i, r := range ids {
		v, e := s.GetErrorLog(ctx, r.ID)
		if e != nil || (v.ResolutionReason == "old_version_24h") != (i == 0 || i == 3) {
			t.Fatal("unexpected resolution", i, e)
		}
	}
	if count, e := s.CountUnresolvedErrors(ctx); e != nil || count != 4 {
		t.Fatal("badge count", count, e)
	}
	items[3].AgentVersion = "2"
	items[3].LastAt = Now()
	if _, err = s.UpsertErrorLogs(ctx, items[3:4]); err != nil {
		t.Fatal(err)
	}
	v, err := s.GetErrorLog(ctx, ids[3].ID)
	if err != nil || v.ResolvedAt != 0 || v.ResolutionReason != "" || v.AgentVersion != "2" {
		t.Fatal("reopen failed", err)
	}
}
