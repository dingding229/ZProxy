package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func openAudit2TestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "audit2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeAudit2User(name string) User {
	return User{
		Name:          name,
		UUID:          "uuid-" + name,
		SSKey:         "ss-" + name,
		AnyTLSPass:    "atls-" + name,
		SocksUser:     "su-" + name,
		SocksPass:     "sp-" + name,
		SnellPSK:      "psk-" + name,
		ShadowTLSPass: "stls-" + name,
		SubToken:      "sub-" + name,
		Enabled:       true,
	}
}

func TestAudit2_DB02_DeleteUserAndPlanCleansAccessRules(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, makeAudit2User("u-del"))
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	p, err := st.CreatePlan(ctx, Plan{Name: "p-del", PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}

	var initialGlobal int
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_rules WHERE scope_type = 'global'`).Scan(&initialGlobal)

	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
		 VALUES ('g', 'domain', 'global.example', 'block', 'global', 0, 1, 1, '', 1, 1),
		        ('u', 'domain', 'user.example', 'block', 'user', ?, 2, 1, '', 1, 1),
		        ('p', 'domain', 'plan.example', 'block', 'plan', ?, 3, 1, '', 1, 1)`,
		u.ID, p.ID,
	); err != nil {
		t.Fatalf("insert access_rules: %v", err)
	}

	if err := st.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if _, err := st.DeletePlan(ctx, p.ID, 0); err != nil {
		t.Fatalf("delete plan: %v", err)
	}

	var userRules, planRules, globalRules int
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_rules WHERE scope_type = 'user' AND scope_id = ?`, u.ID).Scan(&userRules)
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_rules WHERE scope_type = 'plan' AND scope_id = ?`, p.ID).Scan(&planRules)
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_rules WHERE scope_type = 'global'`).Scan(&globalRules)

	if userRules != 0 || planRules != 0 || globalRules != initialGlobal+1 {
		t.Fatalf("unexpected remaining access_rules: user=%d plan=%d global=%d (initialGlobal=%d)", userRules, planRules, globalRules, initialGlobal)
	}
}

func TestAudit2_DB04_DB23_HistoryCleanups(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-clean", Address: "1.1.1.1", TokenHash: "tok-hash-clean"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	u, err := st.CreateUser(ctx, makeAudit2User("u-clean"))
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	p, err := st.CreatePlan(ctx, Plan{Name: "p-clean", PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC)
	if err != nil {
		t.Fatalf("assign plan: %v", err)
	}

	oldTS := int64(1000)
	newTS := int64(5000)
	cutoff := int64(3000)

	if _, err := st.DB.ExecContext(ctx, `INSERT INTO audit_logs (actor, action, target, detail_json, ip, created_at) VALUES ('a', 'x', '', '{}', '', ?), ('a', 'x', '', '{}', '', ?)`, oldTS, newTS); err != nil {
		t.Fatalf("insert audit_logs: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO agent_upgrades (node_id, target_version, state, started_at, finished_at) VALUES (?, '0.0.1', 'succeeded', ?, ?), (?, '0.0.2', 'succeeded', ?, ?)`, n.ID, oldTS, oldTS, n.ID, newTS, newTS); err != nil {
		t.Fatalf("insert agent_upgrades: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO node_quota_periods (node_id, period_start, period_end, used_bytes, rx_bytes, tx_bytes, calib_bytes, quota_bytes, quota_mode, created_at) VALUES (?, 100, ?, 1, 1, 0, 0, 10, 'both', ?), (?, 4000, ?, 1, 1, 0, 0, 10, 'both', ?)`, n.ID, oldTS, oldTS, n.ID, newTS, newTS); err != nil {
		t.Fatalf("insert node_quota_periods: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at) VALUES (?, 100, ?, 1, 0, ?), (?, 4000, ?, 1, 0, ?), (?, 0, 0, 1, 0, ?)`, up.ID, oldTS, oldTS, up.ID, newTS, newTS, up.ID, oldTS); err != nil {
		t.Fatalf("insert user_plan_usage: %v", err)
	}

	if n1, err := st.OpsRepository().CleanupOldAuditLogs(ctx, cutoff); err != nil || n1 != 1 {
		t.Fatalf("CleanupOldAuditLogs: n=%d err=%v", n1, err)
	}
	if n2, err := st.CleanupOldAgentUpgrades(ctx, cutoff); err != nil || n2 != 1 {
		t.Fatalf("CleanupOldAgentUpgrades: n=%d err=%v", n2, err)
	}
	if n3, err := st.CleanupOldNodeQuotaPeriods(ctx, cutoff); err != nil || n3 != 1 {
		t.Fatalf("CleanupOldNodeQuotaPeriods: n=%d err=%v", n3, err)
	}
	if n4, err := st.CleanupOldUserPlanUsage(ctx, cutoff); err != nil || n4 != 1 {
		t.Fatalf("CleanupOldUserPlanUsage: n=%d err=%v", n4, err)
	}
}

func TestAudit2_DB05_CheckAdminLoginIPHistory(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	hasHist, seenIP, err := st.OpsRepository().CheckAdminLoginIPHistory(ctx, "admin", "1.2.3.4")
	if err != nil || hasHist || seenIP {
		t.Fatalf("empty history expected (false,false), got (%v,%v,%v)", hasHist, seenIP, err)
	}

	if err := st.CreateAuditLog(ctx, "admin", "auth.login", "admin", map[string]any{}, "1.2.3.4"); err != nil {
		t.Fatalf("insert audit: %v", err)
	}
	hasHist, seenIP, err = st.OpsRepository().CheckAdminLoginIPHistory(ctx, "admin", "1.2.3.4")
	if err != nil || !hasHist || !seenIP {
		t.Fatalf("same ip expected (true,true), got (%v,%v,%v)", hasHist, seenIP, err)
	}
	hasHist, seenIP, err = st.OpsRepository().CheckAdminLoginIPHistory(ctx, "admin", "5.6.7.8")
	if err != nil || !hasHist || seenIP {
		t.Fatalf("new ip expected (true,false), got (%v,%v,%v)", hasHist, seenIP, err)
	}
}

func TestAudit2_DB07_QueryProbeMatrix(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-probe", Address: "1.1.1.1", TokenHash: "tok-probe"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t1, err := st.CreateProbeTarget(ctx, "T1", ProbeKindCustom, nil, "1.1.1.1:443", true)
	if err != nil {
		t.Fatalf("create t1: %v", err)
	}
	t2, err := st.CreateProbeTarget(ctx, "T2", ProbeKindCustom, nil, "8.8.8.8:443", true)
	if err != nil {
		t.Fatalf("create t2: %v", err)
	}
	now := Now()
	if err := st.InsertProbeResults(ctx, n.ID, now-10, []wire.ProbeResult{
		{TargetID: t1.ID, Sent: 1, Lost: 0, MinMs: 20, AvgMs: 20, MaxMs: 20},
		{TargetID: t2.ID, Sent: 1, Lost: 1, Error: "err-old"},
	}); err != nil {
		t.Fatalf("insert probe results 1: %v", err)
	}
	if err := st.InsertProbeResults(ctx, n.ID, now-5, []wire.ProbeResult{
		{TargetID: t1.ID, Sent: 1, Lost: 1, Error: "timeout"},
		{TargetID: t2.ID, Sent: 1, Lost: 1, Error: "err-latest"},
	}); err != nil {
		t.Fatalf("insert probe results 2: %v", err)
	}

	cells, err := st.QueryProbeMatrix(ctx, now-60)
	if err != nil {
		t.Fatalf("QueryProbeMatrix: %v", err)
	}
	byTarget := map[int64]ProbeMatrixCell{}
	for _, c := range cells {
		byTarget[c.TargetID] = c
	}
	if byTarget[t1.ID].Error != "" || byTarget[t1.ID].Sent != 2 || byTarget[t1.ID].Lost != 1 {
		t.Fatalf("t1 unexpected: %+v", byTarget[t1.ID])
	}
	if byTarget[t2.ID].Error != "err-latest" || byTarget[t2.ID].Sent != 2 || byTarget[t2.ID].Lost != 2 {
		t.Fatalf("t2 unexpected: %+v", byTarget[t2.ID])
	}
}

func TestAudit2_DB08_AttachCurrentUsageBatch(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	loc := time.UTC
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, loc).Unix()

	p, err := st.CreatePlan(ctx, Plan{Name: "p-batch", QuotaBytes: 10000, PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	u1, _ := st.CreateUser(ctx, makeAudit2User("u1"))
	u2, _ := st.CreateUser(ctx, makeAudit2User("u2"))
	up1, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: p.ID}, loc)
	if err != nil {
		t.Fatalf("assign up1: %v", err)
	}
	up2, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u2.ID, PlanID: p.ID}, loc)
	if err != nil {
		t.Fatalf("assign up2: %v", err)
	}

	ps1, pe1 := CalcPeriodWindow(up1, now, loc)
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at) VALUES (?, ?, ?, 1234, 0, ?)`,
		up1.ID, ps1, pe1, now,
	); err != nil {
		t.Fatalf("seed usage up1: %v", err)
	}
	if _, _, err := st.AddUserPlanTraffic(ctx, up1.ID, 500, now, loc); err != nil {
		t.Fatalf("AddUserPlanTraffic up1: %v", err)
	}
	ps2, pe2 := CalcPeriodWindow(up2, now, loc)
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at) VALUES (?, ?, ?, 5678, 0, ?)`,
		up2.ID, ps2, pe2, now,
	); err != nil {
		t.Fatalf("seed usage up2: %v", err)
	}

	list, err := st.ListUserPlansByUserIDs(ctx, []int64{u1.ID, u2.ID}, now, loc)
	if err != nil {
		t.Fatalf("ListUserPlansByUserIDs: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 user plans, got %d", len(list))
	}
	gotUsed := map[int64]int64{}
	gotExtra := map[int64]int64{}
	for _, item := range list {
		gotUsed[item.ID] = item.UsedBytes
		gotExtra[item.ID] = item.ExtraBytes
	}
	if gotUsed[up1.ID] != 1234 || gotExtra[up1.ID] != 500 || gotUsed[up2.ID] != 5678 {
		t.Fatalf("unexpected batched usage: used=%+v extra=%+v", gotUsed, gotExtra)
	}
}

func TestAudit2_DB10_QueryUserIPDailyPrefixRange(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	loc := time.UTC
	ts := time.Date(2026, 5, 10, 10, 0, 0, 0, loc).Unix()
	day := DayStartUnix(ts, loc)

	u, _ := st.CreateUser(ctx, makeAudit2User("u-ip"))
	if err := st.UpsertUserIPDaily(ctx, ts, []wire.OnlineUser{
		{UserID: u.ID, IPs: []string{"192.168.1.10", "192.168.2.20", "10.0.0.1"}, Conns: 1},
	}, loc); err != nil {
		t.Fatalf("UpsertUserIPDaily: %v", err)
	}

	rows, total, err := st.QueryUserIPDaily(ctx, day, day, u.ID, "192.168.1.", 50, 0)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].IP != "192.168.1.10" {
		t.Fatalf("prefix filter mismatch: total=%d rows=%+v err=%v", total, rows, err)
	}
	// '%' must be treated literally, not as SQL wildcard
	rows, total, err = st.QueryUserIPDaily(ctx, day, day, u.ID, "%", 50, 0)
	if err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("wildcard filter should return 0, got total=%d err=%v", total, err)
	}
}

func TestAudit2_DB12_NodeTodayTraffic(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	n1, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-t1", Address: "1.1.1.1", TokenHash: "tok-t1"})
	if err != nil {
		t.Fatalf("create n1: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-t2", Address: "2.2.2.2", TokenHash: "tok-t2"})
	if err != nil {
		t.Fatalf("create n2: %v", err)
	}
	u, err := st.CreateUser(ctx, makeAudit2User("u-t"))
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb1, err := st.CreateInboundWithSplit(ctx, Inbound{NodeID: n1.ID, Tag: "inb1", Protocol: "vless", Port: 10001, Enabled: true, SettingsJSON: "{}"}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	f1, err := st.CreateForward(ctx, Forward{NodeID: n1.ID, Name: "f1", Port: 20001, Network: "tcp", Targets: []wire.ForwardTarget{{Addr: "1.1.1.1:443", Weight: 1}}, Enabled: true})
	if err != nil {
		t.Fatalf("create f1: %v", err)
	}
	f2, err := st.CreateForward(ctx, Forward{NodeID: n2.ID, Name: "f2", Port: 20002, Network: "tcp", Targets: []wire.ForwardTarget{{Addr: "2.2.2.2:443", Weight: 1}}, Enabled: true})
	if err != nil {
		t.Fatalf("create f2: %v", err)
	}

	now := Now()
	dayStart := now - (now % 86400)
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO traffic_daily (user_id, inbound_id, day, up, down) VALUES (?, ?, ?, 100, 200)`, u.ID, inb1.ID, dayStart); err != nil {
		t.Fatalf("insert traffic_daily: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down) VALUES (?, ?, 30, 40), (?, ?, 50, 60)`, f1.ID, dayStart+3600, f2.ID, dayStart+3600); err != nil {
		t.Fatalf("insert forward_traffic_hourly: %v", err)
	}

	list, err := st.NodeTodayTraffic(ctx, dayStart)
	if err != nil {
		t.Fatalf("NodeTodayTraffic: %v", err)
	}
	byNode := map[int64]NodeTrafficSummary{}
	for _, item := range list {
		byNode[item.NodeID] = item
	}
	if byNode[n1.ID].Up != 130 || byNode[n1.ID].Down != 240 {
		t.Fatalf("n1 traffic mismatch: %+v", byNode[n1.ID])
	}
	if byNode[n2.ID].Up != 50 || byNode[n2.ID].Down != 60 {
		t.Fatalf("n2 traffic mismatch: %+v", byNode[n2.ID])
	}
}

func TestAudit2_DB15_DeleteCertificateInUse(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	n, _ := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-cert", Address: "1.1.1.1", TokenHash: "tok-cert"})
	c, err := st.CreateCertificate(ctx, Certificate{
		Name:      "c1",
		Source:    "upload",
		CertPEM:   "cert",
		KeyPEMEnc: "key",
		Domains:   []string{"example.com"},
		NotAfter:  Now() + 86400,
	})
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       n.ID,
		Tag:          "inb-cert",
		Protocol:     "trojan",
		Port:         10443,
		Enabled:      true,
		CertID:       c.ID,
		SettingsJSON: "{}",
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	// Ensure cert_id column is populated for the FK reference check
	if _, err := st.DB.ExecContext(ctx, `UPDATE inbounds SET cert_id = ? WHERE id = ?`, c.ID, inb.ID); err != nil {
		t.Fatalf("set inbound cert_id: %v", err)
	}
	if _, err := st.DeleteCertificate(ctx, c.ID); !errors.Is(err, ErrCertInUse) {
		t.Fatalf("expected ErrCertInUse, got %v", err)
	}
	if _, _, err := st.DeleteInboundWithRelays(ctx, inb.ID); err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	if _, err := st.DeleteCertificate(ctx, c.ID); err != nil {
		t.Fatalf("delete unused cert failed: %v", err)
	}
}

func TestAudit2_DB16_EvaluateAllNodeQuotasPrecheck(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	loc := time.UTC
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, loc)

	n, _ := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-q", Address: "1.1.1.1", TokenHash: "tok-q"})
	_, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, n.ID, n.Name, n.Address, n.RelayAddress, n.EgressIPs, n.CountryCode, n.Enabled, n.Sort, n.RouteSetID, NodeQuotaConfig{
		QuotaBytes:    1000,
		QuotaResetDay: 1,
		QuotaMode:     QuotaModeBoth,
		QuotaAction:   QuotaActionDisableInbounds,
	}, nil)
	if err != nil {
		t.Fatalf("UpdateNodeQuota: %v", err)
	}

	// First run initializes quota_period_start
	changed, err := st.EvaluateAllNodeQuotas(ctx, now, loc)
	if err != nil || len(changed) != 0 {
		t.Fatalf("first eval: changed=%v err=%v", changed, err)
	}
	// Steady-state second run should skip write tx cleanly
	changed, err = st.EvaluateAllNodeQuotas(ctx, now, loc)
	if err != nil || len(changed) != 0 {
		t.Fatalf("steady eval: changed=%v err=%v", changed, err)
	}

	// Add traffic exceeding quota -> must trigger exceeded + config change
	day := DayStartUnix(now.Unix(), loc)
	_, _ = st.DB.ExecContext(ctx, `INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, 600, 600)`, n.ID, day)
	changed, err = st.EvaluateAllNodeQuotas(ctx, now, loc)
	if err != nil || len(changed) != 1 || changed[0] != n.ID {
		t.Fatalf("exceeded eval expected [%d], got %v (err=%v)", n.ID, changed, err)
	}
}

func TestAudit2_DB09_DB19_BatchHelpers(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	n1, _ := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-b1", Address: "1.1.1.1", TokenHash: "tok-b1"})
	n2, _ := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-b2", Address: "2.2.2.2", TokenHash: "tok-b2"})

	bumped, err := st.BumpNodesRevision(ctx, []int64{n1.ID, n2.ID, 999999, n1.ID})
	if err != nil || len(bumped) != 2 {
		t.Fatalf("BumpNodesRevision: bumped=%v err=%v", bumped, err)
	}

	rs, _, err := st.CreateRouteSet(ctx, RouteSet{Name: "rs-b1", DefaultOutbound: "direct"}, []RouteRule{
		{Enabled: true, Outbound: "block", ConditionsJSON: `{"domain":["example.com"]}`},
	})
	if err != nil {
		t.Fatalf("CreateRouteSet: %v", err)
	}
	grouped, err := st.ListAllRouteRulesGrouped(ctx)
	if err != nil || len(grouped[rs.ID]) != 1 {
		t.Fatalf("ListAllRouteRulesGrouped: %+v err=%v", grouped, err)
	}

	summaries, err := st.BuildNodeQuotaSummariesBatch(ctx, []Node{n1, n2}, time.Now(), time.UTC)
	if err != nil || len(summaries) != 2 {
		t.Fatalf("BuildNodeQuotaSummariesBatch: len=%d err=%v", len(summaries), err)
	}
}
