package configbuild_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestBuildPureFunction(t *testing.T) {
	// 32 字节原始 SS2022 密钥
	raw32 := make([]byte, 32)
	for i := range raw32 {
		raw32[i] = byte(i + 1)
	}
	ssKey32 := base64.StdEncoding.EncodeToString(raw32)
	ssKey16 := base64.StdEncoding.EncodeToString(raw32[:16])

	users := []store.User{
		{
			ID: 1, Name: "alice", Enabled: true,
			UUID: "uuid-1", SSKey: ssKey32, AnyTLSPass: "any-1",
			SocksUser: "s1", SocksPass: "sp1", SnellPSK: "psk-1",
		},
		{
			ID: 2, Name: "bob", Enabled: true,
			UUID: "uuid-2", SSKey: ssKey32, AnyTLSPass: "any-2",
			SocksUser: "s2", SocksPass: "sp2", SnellPSK: "psk-2",
		},
		{
			ID: 3, Name: "disabled", Enabled: false,
			UUID: "uuid-3", SSKey: ssKey32, AnyTLSPass: "any-3",
			SocksUser: "s3", SocksPass: "sp3", SnellPSK: "psk-3",
		},
	}

	inbounds := []store.Inbound{
		{
			ID: 10, Tag: "socks-all", Protocol: wire.ProtoSocks5, Listen: "::", Port: 1080,
			SettingsJSON: `{"udp":true}`, Enabled: true, AccessLog: true,
		},
		{
			ID: 11, Tag: "ss-128", Protocol: wire.ProtoSS2022, Listen: "", Port: 8388,
			SettingsJSON: `{"method":"2022-blake3-aes-128-gcm","server_key":"srv","udp":true}`,
			Enabled: true,
		},
		{
			ID: 12, Tag: "vless-1", Protocol: wire.ProtoVLESS, Listen: "::", Port: 443,
			SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"reality","reality":{"dest":"example.com:443"}}}`, Enabled: true,
		},
		{
			ID: 13, Tag: "anytls-1", Protocol: wire.ProtoAnyTLS, Listen: "::", Port: 8443,
			SettingsJSON: `{}`, Enabled: true,
		},
		{
			ID: 14, Tag: "snell-1", Protocol: wire.ProtoSnell, Listen: "::", Port: 9999,
			SettingsJSON: `{"version":4,"obfs":"off"}`, Enabled: true,
		},
		{
			ID: 15, Tag: "disabled-inb", Protocol: wire.ProtoSocks5, Listen: "::", Port: 1081,
			SettingsJSON: `{}`, Enabled: false,
		},
	}

	got := configbuild.Build(configbuild.Input{
		Revision: 7,
		Inbounds: inbounds,
		Users:    users,
		PlanAccess: map[int64]map[int64]store.PlanRateLimit{
			10: {1: {}, 2: {}},
			11: {1: {}},
			12: {1: {}, 2: {}},
			13: {2: {}},
			14: {1: {}, 2: {}},
		},
		UserPorts: map[int64]map[int64]int{
			14: {1: 30001}, // bob 没有分配 snell 端口，应被跳过
		},
	})

	if got.Revision != 7 {
		t.Fatalf("Revision = %d, want 7", got.Revision)
	}
	if len(got.Inbounds) != 5 {
		t.Fatalf("len(Inbounds) = %d, want 5", len(got.Inbounds))
	}

	// socks-all: 两个启用用户
	if got.Inbounds[0].Tag != "socks-all" || len(got.Inbounds[0].Users) != 2 || !got.Inbounds[0].AccessLog {
		t.Fatalf("unexpected socks inbound: %+v", got.Inbounds[0])
	}
	if got.Inbounds[0].Users[0].Username != "s1" || got.Inbounds[0].Users[0].Password != "sp1" {
		t.Fatalf("unexpected socks cred: %+v", got.Inbounds[0].Users[0])
	}

	// ss-128: 默认监听 "::"，仅 alice，密钥截取前 16 字节
	if got.Inbounds[1].Listen != "::" || len(got.Inbounds[1].Users) != 1 || got.Inbounds[1].Users[0].Key != ssKey16 {
		t.Fatalf("unexpected ss-128 inbound: %+v", got.Inbounds[1])
	}

	// vless-1: 两个启用用户，携带 UUID
	if len(got.Inbounds[2].Users) != 2 || got.Inbounds[2].Users[1].UUID != "uuid-2" {
		t.Fatalf("unexpected vless inbound: %+v", got.Inbounds[2])
	}

	// anytls-1: 仅 bob，携带 AnyTLSPass
	if len(got.Inbounds[3].Users) != 1 || got.Inbounds[3].Users[0].Password != "any-2" {
		t.Fatalf("unexpected anytls inbound: %+v", got.Inbounds[3])
	}

	// snell-1: inbound.Port 归 0，仅 alice 有端口 30001
	if got.Inbounds[4].Port != 0 || len(got.Inbounds[4].Users) != 1 {
		t.Fatalf("unexpected snell inbound: %+v", got.Inbounds[4])
	}
	if got.Inbounds[4].Users[0].Port != 30001 || got.Inbounds[4].Users[0].PSK != "psk-1" {
		t.Fatalf("unexpected snell user cred: %+v", got.Inbounds[4].Users[0])
	}
}

func TestBuildForNodeFromSQLite(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "tokyo-1", Address: "jp.example.com", TokenHash: "hash-1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	rev, err := st.BumpNodeRevision(ctx, node.ID)
	if err != nil || rev != 1 {
		t.Fatalf("bump rev: rev=%d err=%v", rev, err)
	}

	// 直接插入用户、入站、inbound_users 和 snell_ports
	now := store.Now()
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO users (id, name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, created_at, updated_at)
		 VALUES
		   (1, 'u1', 1, 'sub1', 'uuid-1', 'key1', 'ap1', 'su1', 'sp1', 'psk1', ?, ?),
		   (2, 'u2', 1, 'sub2', 'uuid-2', 'key2', 'ap2', 'su2', 'sp2', 'psk2', ?, ?),
		   (3, 'u3', 0, 'sub3', 'uuid-3', 'key3', 'ap3', 'su3', 'sp3', 'psk3', ?, ?)`,
		now, now, now, now, now, now,
	)
	if err != nil {
		t.Fatalf("insert users: %v", err)
	}

	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO inbounds (id, node_id, tag, protocol, listen, port, settings_json, access_log, enabled, sort, created_at, updated_at)
		 VALUES
		   (100, ?, 'socks', 'socks5', '::', 1080, '{"udp":true}', 0, 1, 1, ?, ?),
		   (101, ?, 'snell', 'snell',  '::', 0,    '{"version":4}', 0, 1, 2, ?, ?)`,
		node.ID, now, now, node.ID, now, now,
	)
	if err != nil {
		t.Fatalf("insert inbounds: %v", err)
	}
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO sub_nodes (id, kind, inbound_id, visible, sort, created_at, updated_at)
		 VALUES (1000, 'direct', 100, 1, 0, ?, ?), (1001, 'direct', 101, 1, 0, ?, ?)`,
		now, now, now, now,
	)
	if err != nil {
		t.Fatalf("insert sub_nodes: %v", err)
	}
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO plans (id, name, period_kind, count_mode, multiplier, created_at, updated_at)
		 VALUES (1, 'p-snell', 'none', 'both', 1.0, ?, ?), (2, 'p-both', 'none', 'both', 1.0, ?, ?)`,
		now, now, now, now,
	)
	if err != nil {
		t.Fatalf("insert plans: %v", err)
	}
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO plan_sub_nodes (plan_id, sub_node_id) VALUES (1, 1001), (2, 1000), (2, 1001)`,
	)
	if err != nil {
		t.Fatalf("insert plan_sub_nodes: %v", err)
	}
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO user_plans (user_id, plan_id, status, starts_at, created_at, updated_at)
		 VALUES (1, 1, 'active', ?, ?, ?), (2, 2, 'active', ?, ?, ?)`,
		now, now, now, now, now, now,
	)
	if err != nil {
		t.Fatalf("insert user_plans: %v", err)
	}
	_, err = st.DB.ExecContext(ctx, `INSERT INTO user_ports (inbound_id, node_id, user_id, port) VALUES (101, ?, 1, 20001), (101, ?, 2, 20002)`, node.ID, node.ID)
	if err != nil {
		t.Fatalf("insert user_ports: %v", err)
	}

	cfg, err := configbuild.BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if cfg.Revision != 1 {
		t.Fatalf("Revision = %d, want 1", cfg.Revision)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("len(Inbounds) = %d, want 2", len(cfg.Inbounds))
	}
	if cfg.Inbounds[0].Tag != "socks" || len(cfg.Inbounds[0].Users) != 1 || cfg.Inbounds[0].Users[0].ID != 2 {
		t.Fatalf("unexpected socks inbound: %+v", cfg.Inbounds[0])
	}
	if cfg.Inbounds[1].Tag != "snell" || len(cfg.Inbounds[1].Users) != 2 {
		t.Fatalf("unexpected snell inbound: %+v", cfg.Inbounds[1])
	}
	if cfg.Inbounds[1].Users[0].Port != 20001 || cfg.Inbounds[1].Users[1].Port != 20002 {
		t.Fatalf("unexpected snell ports: %+v", cfg.Inbounds[1].Users)
	}
	// 确认可以正常序列化为 JSON
	if _, err := json.Marshal(cfg); err != nil {
		t.Fatalf("marshal config: %v", err)
	}
}

func TestDeriveSS2022UserKey(t *testing.T) {
	raw32 := make([]byte, 32)
	for i := range raw32 {
		raw32[i] = byte(i + 10)
	}
	b64_32 := base64.StdEncoding.EncodeToString(raw32)
	b64_16 := base64.StdEncoding.EncodeToString(raw32[:16])
	b64_8 := base64.StdEncoding.EncodeToString(raw32[:8])

	// aes-128 取前 16 字节
	k128, err := configbuild.DeriveSS2022UserKey(b64_32, "2022-blake3-aes-128-gcm")
	if err != nil || k128 != b64_16 {
		t.Fatalf("aes-128 derive = (%q, %v), want (%q, nil)", k128, err, b64_16)
	}

	// aes-256 取全部 32 字节
	k256, err := configbuild.DeriveSS2022UserKey(b64_32, "2022-blake3-aes-256-gcm")
	if err != nil || k256 != b64_32 {
		t.Fatalf("aes-256 derive = (%q, %v), want (%q, nil)", k256, err, b64_32)
	}

	// 非法 base64 报错
	if _, err := configbuild.DeriveSS2022UserKey("not-valid-base64!!!", "2022-blake3-aes-128-gcm"); err == nil {
		t.Fatalf("expected error for invalid base64")
	}

	// 长度不足报错（不 panic）
	if _, err := configbuild.DeriveSS2022UserKey(b64_8, "2022-blake3-aes-128-gcm"); err == nil {
		t.Fatalf("expected error for 8-byte key with aes-128")
	}
	if _, err := configbuild.DeriveSS2022UserKey(b64_16, "2022-blake3-aes-256-gcm"); err == nil {
		t.Fatalf("expected error for 16-byte key with aes-256")
	}

	// chacha20 取全部 32 字节
	kcc, err := configbuild.DeriveSS2022UserKey(b64_32, "2022-blake3-chacha20-poly1305")
	if err != nil || kcc != b64_32 {
		t.Fatalf("chacha20 derive = (%q, %v), want (%q, nil)", kcc, err, b64_32)
	}

	// 不支持的加密方式报错
	if _, err := configbuild.DeriveSS2022UserKey(b64_32, "2022-blake3-unknown"); err == nil {
		t.Fatalf("expected error for unsupported method")
	}
}
