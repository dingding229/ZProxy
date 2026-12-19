package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchFixtures(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(modules+"demo/api.go", "package demoapi\ntype Public struct{}\nfunc New() {}")
	write(modules+"demo/repo.go", "package demoapi\ntype Repo struct{}")
	for _, tc := range []struct{ file, target string }{
		{"platform/db/master.go", "master/store"}, {"platform/db/agent.go", "agent"},
		{"agent/master.go", "master/hub"}, {"master/agent.go", "agent/client"},
		{"master/mod/x/app.go", "master/app"}, {"master/mod/x/hub.go", "master/hub"},
		{"master/mod/x/server.go", "master/server"}, {"master/mod/x/nested.go", "master/mod/demo/internal"},
	} {
		write("internal/"+tc.file, "package fixture\nimport _ \"zproxy/internal/"+tc.target+"\"")
	}
	write(modules+"x/alias.go", `package fixture
import d "zproxy/internal/master/mod/demo"
var _ d.Repo`)
	write(modules+"x/valid.go", `package fixture
import ("zproxy/internal/master/mod/demo"; _ "zproxy/internal/platform/db"; _ "zproxy/internal/master/mod/x/local"; _ "time")
var _ demoapi.Public
func use() { demoapi.New() }
const q = "INSERT OR IGNORE INTO demo_a(id) VALUES (?) ON CONFLICT DO UPDATE SET id=1; UPDATE demo_b SET n=1; DELETE FROM demo_c"
const read = "SELECT * FROM demo_read"
const msg = "update failed"`)
	write("internal/agent/ignored_test.go", `package fixture
import _ "zproxy/internal/master/hub"
const q = "DELETE FROM ignored"`)
	r, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.violations, "\n")
	if len(r.violations) != 9 {
		t.Fatalf("unexpected violations: %s", got)
	}
	for _, suffix := range []string{"db/master.go", "db/agent.go", "agent/master.go", "master/agent.go", "x/app.go", "x/hub.go", "x/server.go", "x/nested.go", "demo.Repo"} {
		if !strings.Contains(got, suffix) {
			t.Errorf("missing %s: %s", suffix, got)
		}
	}
	tables := r.tables[modules+"x"]
	if len(r.tables) != 1 || len(tables) != 3 || !tables["demo_a"] || !tables["demo_b"] || !tables["demo_c"] {
		t.Fatalf("unexpected writes: %v", r.tables)
	}
}

func TestArchOpsTableOwnership(t *testing.T) {
	root := t.TempDir()
	const fixture = `package demo
func writes() {
	_ = "INSERT INTO audit_logs (id) VALUES (?)"
	_ = "INSERT OR IGNORE INTO main.events (id) VALUES (?)"
	_ = "UPDATE error_logs AS e SET count=1"
	_ = "DELETE FROM alert_channels"
	_ = "REPLACE INTO alert_rules (event_type) VALUES (?)"
	r.DeleteBatched(ctx, "alert_deliveries", "created_at < ?", cutoff)
	_ = "SELECT * FROM audit_logs"
}`
	for _, pkg := range []string{modules + "ops", "internal/master/store"} {
		dir := filepath.Join(root, filepath.FromSlash(pkg))
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "repo.go"), []byte(fixture), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.violations) != 6 {
		t.Fatalf("expected six violations: %v", r.violations)
	}
	for _, table := range []string{"audit_logs", "events", "error_logs", "alert_channels", "alert_rules", "alert_deliveries"} {
		want := "internal/master/store writes " + table + " owned by " + modules + "ops"
		if !strings.Contains(strings.Join(r.violations, "\n"), want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestArchModuleTableOwnership(t *testing.T) {
	root := t.TempDir()
	for table, owner := range tableOwners {
		for _, pkg := range []string{owner, "internal/master/store"} {
			dir := filepath.Join(root, filepath.FromSlash(pkg))
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			fixture := "package fixture\nconst query = `DELETE FROM " + table + "`\n"
			if err := os.WriteFile(filepath.Join(dir, table+".go"), []byte(fixture), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	r, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.violations) != len(tableOwners) {
		t.Fatalf("expected one violation per table: %v", r.violations)
	}
	for table, owner := range tableOwners {
		want := "internal/master/store writes " + table + " owned by " + owner
		if !strings.Contains(strings.Join(r.violations, "\n"), want) {
			t.Errorf("missing %s", want)
		}
	}
}
