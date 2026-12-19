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
