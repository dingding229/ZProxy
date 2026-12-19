// Package archtest checks source boundaries without compiling the packages it scans.
package archtest

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	project = "zproxy/"
	modules = "internal/master/mod/"
)

func under(pkg, root string) bool {
	return pkg == root || strings.HasPrefix(pkg, root+"/")
}

func module(pkg string) string {
	if rest, ok := strings.CutPrefix(pkg, modules); ok {
		name, _, _ := strings.Cut(rest, "/")
		return name
	}
	return ""
}

// Shared packages that stay at their original paths during the migration.
var shared = []string{
	"internal/platform", "internal/wire", "internal/core", "internal/release", "internal/logx",
	"internal/buildinfo", "internal/safego", "internal/runtimeutil", "internal/watchdog", "internal/master/safehttp", "internal/master/ipgeo", "internal/master/config",
}

// Rules apply to production imports, including files for other build targets.
var boundaries = []struct {
	from, forbidden string
}{
	{"internal/platform", "internal/master"},
	{"internal/platform", "internal/agent"},
	{"internal/agent", "internal/master"},
	{"internal/master", "internal/agent"},
}

type source struct {
	pkg  string
	tree *ast.File
}

type report struct {
	violations []string
	tables     map[string]map[string]bool
	files      int
}

// Scan every source once. Keep package names and api.go declarations for resolving
// selectors even when an import is aliased or the directory and package differ.
func scan(root string) (report, error) {
	r := report{tables: make(map[string]map[string]bool)}
	fset := token.NewFileSet()
	var sources []source
	names := make(map[string]string)
	api := make(map[string]map[string]bool)
	err := filepath.WalkDir(root, func(filename string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if filename != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "node_modules" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(root, filename)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		pkg := path.Dir(rel)
		data, err := os.ReadFile(filename)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, rel, data, 0)
		if err != nil {
			return err
		}
		names[pkg] = file.Name.Name
		if module(pkg) != "" && name == "api.go" {
			api[pkg] = make(map[string]bool)
			for ident := range file.Scope.Objects {
				if token.IsExported(ident) {
					api[pkg][ident] = true
				}
			}
		}
		sources = append(sources, source{pkg, file})
		return nil
	})
	if err != nil {
		return r, err
	}
	r.files = len(sources)
	for _, src := range sources {
		cross := make(map[string]string)
		for _, spec := range src.tree.Imports {
			raw, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return r, err
			}
			to, local := strings.CutPrefix(raw, project)
			if build.IsLocalImport(raw) {
				to, local = path.Join(src.pkg, raw), true
			}
			if !local {
				continue
			}
			if reason := forbidden(src.pkg, to); reason != "" {
				r.violations = append(r.violations, fmt.Sprintf("%s: %s -> %s (%s)", fset.Position(spec.Pos()), src.pkg, to, reason))
				continue
			}
			if module(src.pkg) == "" || module(to) == "" || module(src.pkg) == module(to) {
				continue
			}
			alias := names[to]
			if spec.Name != nil {
				alias = spec.Name.Name
			}
			if alias == "_" || alias == "." || api[to] == nil {
				r.violations = append(r.violations, fmt.Sprintf("%s: cannot verify api.go import %s", fset.Position(spec.Pos()), to))
				continue
			}
			cross[alias] = to
		}
		ast.Inspect(src.tree, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Obj == nil {
					if to, ok := cross[id.Name]; ok && !api[to][sel.Sel.Name] {
						r.violations = append(r.violations, fmt.Sprintf("%s: %s.%s not exported by api.go", fset.Position(sel.Pos()), to, sel.Sel.Name))
					}
				}
			}
			r.recordSQL(src.pkg, n, fset)
			return true
		})
	}
	sort.Strings(r.violations)
	return r, nil
}

func forbidden(from, to string) string {
	for _, rule := range boundaries {
		if under(from, rule.from) && under(to, rule.forbidden) {
			return "layer boundary"
		}
	}
	owner := module(from)
	if owner == "" || owner == module(to) {
		return ""
	}
	for _, root := range shared {
		if under(to, root) {
			return ""
		}
	}
	if other := module(to); other != "" && to == modules+other {
		return ""
	}
	return "only shared packages and module APIs are allowed"
}

func TestArchBoundaries(t *testing.T) {
	r, err := scan(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range r.violations {
		t.Log(msg)
	}
	t.Logf("Arch: files=%d violations=%d", r.files, len(r.violations))
	r.logSQL(t)
	if len(r.violations) > 0 && os.Getenv("ZPROXY_ARCH_ENFORCE") == "1" {
		t.Fatal("architecture boundary violations")
	}
}
