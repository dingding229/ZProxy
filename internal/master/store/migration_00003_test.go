package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"zproxy/internal/wire"
	"zproxy/migrations"
)

func TestMigration00003VLESSUnify(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, sub)
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}

	// Migrate up to version 2 (before 00003).
	if _, err := p.UpTo(ctx, 2); err != nil {
		t.Fatalf("UpTo(2): %v", err)
	}

	// Insert a node and a legacy vless_reality inbound + a non-vless inbound.
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes(id, name, address, token_hash, created_at, updated_at) VALUES(1, 'n1', '1.2.3.4', 'hash', 1, 1)`); err != nil {
		t.Fatalf("insert node: %v", err)
	}
	type legacyVLESSRealitySettings struct {
		Flow        string   `json:"flow"`
		Dest        string   `json:"dest"`
		ServerNames []string `json:"server_names"`
		PrivateKey  string   `json:"private_key"`
		ShortIDs    []string `json:"short_ids"`
		UDP         bool     `json:"udp"`
	}
	legacy := legacyVLESSRealitySettings{
		Flow:        "xtls-rprx-vision",
		Dest:        "www.microsoft.com:443",
		ServerNames: []string{"www.microsoft.com", "microsoft.com"},
		PrivateKey:  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ShortIDs:    []string{"01020304", ""},
		UDP:         true,
	}
	legacyJSON, _ := json.Marshal(legacy)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO inbounds(id, node_id, tag, protocol, listen, port, settings_json, created_at, updated_at) VALUES(1, 1, 'vr-1', 'vless_reality', '::', 443, ?, 1, 1)`,
		string(legacyJSON),
	); err != nil {
		t.Fatalf("insert legacy inbound: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO inbounds(id, node_id, tag, protocol, listen, port, settings_json, created_at, updated_at) VALUES(2, 1, 's5-1', 'socks5', '::', 1080, '{"udp":true}', 1, 1)`,
	); err != nil {
		t.Fatalf("insert socks5 inbound: %v", err)
	}

	// Run migration 00003 Up.
	if _, err := p.UpTo(ctx, 3); err != nil {
		t.Fatalf("UpTo(3): %v", err)
	}

	var proto, settingsStr string
	if err := db.QueryRowContext(ctx, `SELECT protocol, settings_json FROM inbounds WHERE id=1`).Scan(&proto, &settingsStr); err != nil {
		t.Fatalf("query migrated row: %v", err)
	}
	if proto != wire.ProtoVLESS {
		t.Fatalf("protocol = %q, want %q", proto, wire.ProtoVLESS)
	}
	var migrated wire.VLESSSettings
	if err := json.Unmarshal([]byte(settingsStr), &migrated); err != nil {
		t.Fatalf("unmarshal migrated VLESSSettings (%s): %v", settingsStr, err)
	}
	if migrated.Flow != legacy.Flow || migrated.Decryption != "none" || migrated.UDP != legacy.UDP {
		t.Fatalf("migrated top fields mismatch: %+v", migrated)
	}
	if migrated.Transport.Type != "tcp" || migrated.Security.Type != "reality" || migrated.Security.Reality == nil {
		t.Fatalf("migrated transport/security mismatch: %+v", migrated)
	}
	r := migrated.Security.Reality
	if r.Dest != legacy.Dest || r.PrivateKey != legacy.PrivateKey ||
		!reflect.DeepEqual(r.ServerNames, legacy.ServerNames) ||
		!reflect.DeepEqual(r.ShortIDs, legacy.ShortIDs) {
		t.Fatalf("migrated reality mismatch: got %+v want %+v", r, legacy)
	}

	// Also insert a vless ws+tls row that Down migration must NOT touch.
	wsJSON := `{"flow":"","decryption":"none","udp":false,"transport":{"type":"ws","path":"/v"},"security":{"type":"tls","cert_pem":"c","key_pem":"k"}}`
	if _, err := db.ExecContext(ctx,
		`INSERT INTO inbounds(id, node_id, tag, protocol, listen, port, settings_json, created_at, updated_at) VALUES(3, 1, 'v-ws', 'vless', '::', 8443, ?, 1, 1)`,
		wsJSON,
	); err != nil {
		t.Fatalf("insert ws inbound: %v", err)
	}

	// Run migration 00003 Down.
	if _, err := p.DownTo(ctx, 2); err != nil {
		t.Fatalf("DownTo(2): %v", err)
	}

	if err := db.QueryRowContext(ctx, `SELECT protocol, settings_json FROM inbounds WHERE id=1`).Scan(&proto, &settingsStr); err != nil {
		t.Fatalf("query downgraded row: %v", err)
	}
	if proto != "vless_reality" {
		t.Fatalf("downgraded protocol = %q, want %q", proto, "vless_reality")
	}
	var downgraded legacyVLESSRealitySettings
	if err := json.Unmarshal([]byte(settingsStr), &downgraded); err != nil {
		t.Fatalf("unmarshal downgraded VLESSRealitySettings (%s): %v", settingsStr, err)
	}
	if !reflect.DeepEqual(downgraded, legacy) {
		t.Fatalf("downgraded mismatch:\ngot:  %+v\nwant: %+v", downgraded, legacy)
	}

	// Verify ws+tls row remained vless.
	if err := db.QueryRowContext(ctx, `SELECT protocol FROM inbounds WHERE id=3`).Scan(&proto); err != nil {
		t.Fatalf("query ws row: %v", err)
	}
	if proto != wire.ProtoVLESS {
		t.Fatalf("ws row protocol = %q, want %q", proto, wire.ProtoVLESS)
	}
}
