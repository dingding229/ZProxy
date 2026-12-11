package configbuild_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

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

func TestBuildForNodeSkipsBrokenCertInbound(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-h3", "1.2.3.4", "hash-h3")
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
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "good-socks", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create good inbound: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "bad-anytls", Protocol: wire.ProtoAnyTLS,
		Listen: "::", Port: 8443, SettingsJSON: `{}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create bad inbound: %v", err)
	}

	resolver := selectiveFailResolver{
		failProto: wire.ProtoAnyTLS,
		err:       errors.New("cert 999 not found"),
	}

	cfg, err := configbuild.BuildForNodeWithResolver(ctx, st, node.ID, resolver)
	if err != nil {
		t.Fatalf("expected BuildForNodeWithResolver to skip broken inbound instead of failing whole node, got err: %v", err)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Tag != "good-socks" {
		t.Fatalf("expected only good-socks in config, got %+v", cfg.Inbounds)
	}
	if len(cfg.Inbounds[0].Users) != 1 {
		t.Fatalf("expected 1 user on good-socks, got %d", len(cfg.Inbounds[0].Users))
	}

	// 禁用用户仍能正常生效，不被坏证书入站卡住
	if _, err := st.UpdateUser(ctx, u.ID, u.Name, u.Note, false); err != nil {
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
