package store_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestListCertificatesByIDsAndInboundCertRef 在完整 goose 迁移后的真实 SQLite 库上
// 验证订阅相关的证书批量查询与 cert_id 入站关联，防止列名/schema 漂移。
func TestListCertificatesByIDsAndInboundCertRef(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub_certs.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK-1", Address: "hk1.example.com", TokenHash: "hash-hk1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name:    "alice",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	cert, err := st.CreateCertificate(ctx, store.Certificate{
		Name:              "e4-selfsigned",
		Domains:           []string{"tls.certlib.test", "*.certlib.test"},
		Source:            "selfsigned",
		CertPEM:           "-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n",
		KeyPEMEnc:         "enc-key",
		NotBefore:         1700000000,
		NotAfter:          1800000000,
		Issuer:            "CN=tls.certlib.test",
		FingerprintSHA256: "AA:BB:CC:DD",
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	settingsJSON := fmt.Sprintf(`{"udp":true,"transport":{"type":"tcp"},"security":{"type":"tls","cert_id":%d}}`, cert.ID)
	inbCert, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "vless-certlib",
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         8443,
		SettingsJSON: settingsJSON,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	snsCert, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inbCert.ID})
	planCert, err := st.CreatePlan(ctx, store.Plan{Name: "p-cert", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{snsCert[0].ID}})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: planCert.ID}, nil); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}

	inbounds, err := st.ListEnabledInboundsForUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListEnabledInboundsForUser: %v", err)
	}
	if len(inbounds) != 1 || inbounds[0].CertID != cert.ID {
		t.Fatalf("expected 1 inbound with cert_id=%d, got %+v", cert.ID, inbounds)
	}

	certs, err := st.ListCertificatesByIDs(ctx, []int64{cert.ID, cert.ID, 0, 99999})
	if err != nil {
		t.Fatalf("ListCertificatesByIDs: %v", err)
	}
	got, ok := certs[cert.ID]
	if !ok {
		t.Fatalf("certificate %d not found in result map: %+v", cert.ID, certs)
	}
	if got.Name != "e4-selfsigned" || got.Source != "selfsigned" || got.FingerprintSHA256 != "AA:BB:CC:DD" {
		t.Fatalf("unexpected certificate metadata: %+v", got)
	}
	if len(got.Domains) != 2 || got.Domains[0] != "tls.certlib.test" {
		t.Fatalf("unexpected certificate domains: %+v", got.Domains)
	}
}

// TestListEnabledInboundsForUserWithPlans 验证有套餐用户仅返回 active 套餐并集，
// 无套餐用户保持原 all_users / inbound_users 行为，且套餐耗尽/停用后不会回退到 all_users。
func TestListEnabledInboundsForUserWithPlans(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub_plans.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP-1", Address: "jp1.example.com", TokenHash: "hash-jp1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	makeInb := func(tag string, port int) store.Inbound {
		t.Helper()
		inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
			NodeID:       node.ID,
			Tag:          tag,
			Protocol:     wire.ProtoSocks5,
			Listen:       "::",
			Port:         port,
			SettingsJSON: `{"udp":false}`,
			Enabled:      true,
		}, nil)
		if err != nil {
			t.Fatalf("CreateInbound %s: %v", tag, err)
		}
		return inb
	}

	inb1 := makeInb("inb-1", 10801)
	inb2 := makeInb("inb-2", 10802)
	_ = makeInb("inb-3-all", 10803)

	uNoPlan, err := st.CreateUser(ctx, store.User{
		Name:      "no-plan",
		UUID:      "11111111-1111-1111-1111-111111111111",
		SubToken:  "sub-token-no-plan",
		SocksUser: "socks-no-plan",
		SocksPass: "pass-no-plan",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("CreateUser no-plan: %v", err)
	}
	uWithPlan, err := st.CreateUser(ctx, store.User{
		Name:      "with-plan",
		UUID:      "22222222-2222-2222-2222-222222222222",
		SubToken:  "sub-token-with-plan",
		SocksUser: "socks-with-plan",
		SocksPass: "pass-with-plan",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("CreateUser with-plan: %v", err)
	}

	// 无套餐用户：订阅为空（0 个入站）
	gotNoPlan, err := st.ListEnabledInboundsForUser(ctx, uNoPlan.ID)
	if err != nil {
		t.Fatalf("ListEnabledInboundsForUser(no-plan): %v", err)
	}
	if len(gotNoPlan) != 0 {
		t.Fatalf("no-plan user expected 0 inbounds, got %+v", gotNoPlan)
	}

	sns1, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb1.ID})
	sns2, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb2.ID})
	// 创建两个套餐：planA -> [inb1], planB -> [inb2]
	planA, err := st.CreatePlan(ctx, store.Plan{
		Name:       "plan-a",
		QuotaBytes: 1024,
		PeriodKind: store.PeriodMonthly,
		CountMode:  store.CountModeBoth,
		Multiplier: 1.0,
		SubNodeIDs: []int64{sns1[0].ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan A: %v", err)
	}
	planB, err := st.CreatePlan(ctx, store.Plan{
		Name:       "plan-b",
		QuotaBytes: 0,
		PeriodKind: store.PeriodNone,
		CountMode:  store.CountModeBoth,
		Multiplier: 1.0,
		SubNodeIDs: []int64{sns2[0].ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan B: %v", err)
	}

	upA, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: uWithPlan.ID,
		PlanID: planA.ID,
	}, nil)
	if err != nil {
		t.Fatalf("CreateUserPlan A: %v", err)
	}
	upB, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: uWithPlan.ID,
		PlanID: planB.ID,
	}, nil)
	if err != nil {
		t.Fatalf("CreateUserPlan B: %v", err)
	}

	// 两份 active 套餐并集：{inb1, inb2}，不包含 all_users=true 的 inb3
	gotBoth, err := st.ListEnabledInboundsForUser(ctx, uWithPlan.ID)
	if err != nil {
		t.Fatalf("ListEnabledInboundsForUser(both): %v", err)
	}
	if len(gotBoth) != 2 || gotBoth[0].ID != inb1.ID || gotBoth[1].ID != inb2.ID {
		t.Fatalf("with-plan user expected [inb1, inb2], got %+v", gotBoth)
	}

	// planA 变为 exhausted -> 仅剩 inb2
	prevA := upA
	upA.Status = store.PlanStatusExhausted
	if applied, _, err := st.UpdateUserPlanStateFlagsAndBumpNodesTx(ctx, prevA, upA, nil, nil); err != nil || !applied {
		t.Fatalf("mark upA exhausted: %v", err)
	}
	gotOnlyB, err := st.ListEnabledInboundsForUser(ctx, uWithPlan.ID)
	if err != nil {
		t.Fatalf("ListEnabledInboundsForUser(onlyB): %v", err)
	}
	if len(gotOnlyB) != 1 || gotOnlyB[0].ID != inb2.ID {
		t.Fatalf("expected only [inb2] after planA exhausted, got %+v", gotOnlyB)
	}

	// planB 也停用 -> 返回空列表，绝不回退到 all_users
	if _, _, _, err := st.SetUserPlanDisabled(ctx, upB.ID, true, store.Now(), nil); err != nil {
		t.Fatalf("disable upB: %v", err)
	}
	gotNone, err := st.ListEnabledInboundsForUser(ctx, uWithPlan.ID)
	if err != nil {
		t.Fatalf("ListEnabledInboundsForUser(none): %v", err)
	}
	if len(gotNone) != 0 {
		t.Fatalf("expected 0 inbounds when all plans inactive, got %+v", gotNone)
	}
}
