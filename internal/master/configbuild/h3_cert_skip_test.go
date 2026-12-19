package configbuild_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/master/certs"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type selectiveFailResolver struct {
	failProto string
	err       error
}

func (r selectiveFailResolver) ResolveInboundSettings(_ context.Context, protocol string, raw json.RawMessage) (json.RawMessage, error) {
	if protocol == r.failProto {
		return nil, r.err
	}
	return raw, nil
}

func TestBuildForNodeSkipsDeterministicCertErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"cert_not_found", fmt.Errorf("cert 999: %w", store.ErrNotFound)},
		{"needs_reentry", fmt.Errorf("decrypt key: %w", certs.ErrCertNeedsReentry)},
		{"invalid_pem", fmt.Errorf("bad pem: %w", certs.ErrCertInvalid)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer st.Close()

			node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-h3", Address: "1.2.3.4", TokenHash: "hash-h3"})
			if err != nil {
				t.Fatalf("create node: %v", err)
			}
			u, err := st.CreateUser(ctx, store.User{
				Name: "alice", Enabled: true, UUID: "uuid-alice", SSKey: "ss-key", AnyTLSPass: "any-pass",
				SocksUser: "alice", SocksPass: "pass", SnellPSK: "psk", SubToken: "sub-alice",
			})
			if err != nil {
				t.Fatalf("create user: %v", err)
			}
			goodInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
				NodeID: node.ID, Tag: "good-socks", Protocol: wire.ProtoSocks5,
				Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
			}, nil)
			if err != nil {
				t.Fatalf("create good inbound: %v", err)
			}
			sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: goodInb.ID})
			plan, err := st.CreatePlan(ctx, store.Plan{Name: "p-h3", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{sns[0].ID}})
			if err != nil {
				t.Fatalf("create plan: %v", err)
			}
			if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, nil); err != nil {
				t.Fatalf("bind plan: %v", err)
			}
			if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
				NodeID: node.ID, Tag: "bad-anytls", Protocol: wire.ProtoAnyTLS,
				Listen: "::", Port: 8443, SettingsJSON: `{}`, Enabled: true,
			}, nil); err != nil {
				t.Fatalf("create bad inbound: %v", err)
			}

			resolver := selectiveFailResolver{
				failProto: wire.ProtoAnyTLS,
				err:       tc.err,
			}

			res, err := configbuild.BuildForNodeDetailed(ctx, st, node.ID, resolver, nil)
			if err != nil {
				t.Fatalf("expected deterministic cert error %q to skip broken inbound, got err: %v", tc.name, err)
			}
			if len(res.Config.Inbounds) != 1 || res.Config.Inbounds[0].Tag != "good-socks" {
				t.Fatalf("expected only good-socks in config, got %+v", res.Config.Inbounds)
			}
			if len(res.Skipped) != 1 || res.Skipped[0].Tag != "bad-anytls" {
				t.Fatalf("expected bad-anytls in Skipped, got %+v", res.Skipped)
			}
			if len(res.Config.Inbounds[0].Users) != 1 {
				t.Fatalf("expected 1 user on good-socks, got %d", len(res.Config.Inbounds[0].Users))
			}

			// 禁用用户仍能正常生效，不被坏证书入站卡住
			if _, err := st.UpdateUserWithSubEntries(ctx, u.ID, u.Name, u.Note, false, ""); err != nil {
				t.Fatalf("disable user: %v", err)
			}
			cfg2, err := configbuild.BuildForNodeWithResolver(ctx, st, node.ID, resolver)
			if err != nil {
				t.Fatalf("rebuild after user disable failed: %v", err)
			}
			if len(cfg2.Inbounds) != 1 || len(cfg2.Inbounds[0].Users) != 0 {
				t.Fatalf("expected disabled user to be removed from good-socks, got %+v", cfg2.Inbounds)
			}

			// 数据库中坏证书入站记录不被删除或改写
			inbs, err := st.ListEnabledInboundsByNode(ctx, node.ID)
			if err != nil {
				t.Fatalf("list inbounds: %v", err)
			}
			if len(inbs) != 2 {
				t.Fatalf("expected both inbounds to remain enabled in DB, got %d", len(inbs))
			}
		})
	}
}

func TestBuildForNodeTransientCertErrorFailsWholeNode(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"deadline_exceeded", fmt.Errorf("query cert: %w", context.DeadlineExceeded)},
		{"canceled", fmt.Errorf("query cert: %w", context.Canceled)},
		{"db_busy", errors.New("SQLITE_BUSY: database is locked")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer st.Close()

			node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-transient", Address: "1.2.3.4", TokenHash: "hash-t"})
			if err != nil {
				t.Fatalf("create node: %v", err)
			}
			if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
				NodeID: node.ID, Tag: "good-socks", Protocol: wire.ProtoSocks5,
				Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
			}, nil); err != nil {
				t.Fatalf("create good inbound: %v", err)
			}
			if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
				NodeID: node.ID, Tag: "tls-inb", Protocol: wire.ProtoAnyTLS,
				Listen: "::", Port: 8443, SettingsJSON: `{}`, Enabled: true,
			}, nil); err != nil {
				t.Fatalf("create tls inbound: %v", err)
			}

			resolver := selectiveFailResolver{
				failProto: wire.ProtoAnyTLS,
				err:       tc.err,
			}
			_, err = configbuild.BuildForNodeDetailed(ctx, st, node.ID, resolver, nil)
			if err == nil {
				t.Fatalf("transient error %q must fail whole build (not silently strip inbound)", tc.name)
			}
		})
	}
}

func TestBuildForNodeDBErrorStillFails(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	_, err = configbuild.BuildForNodeWithResolver(ctx, st, 999999, selectiveFailResolver{})
	if err == nil || !strings.Contains(err.Error(), "get node") {
		t.Fatalf("expected DB/node error to fail whole build, got %v", err)
	}
}
