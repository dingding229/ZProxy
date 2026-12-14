package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestAuditAndEventLabelsCoverage 扫描 internal/master 下全部非测试源码中写入审计日志的 action
// 及写入系统事件的 Event 常量，确保 web/src/lib/audit.ts 与 web/src/components/logs/EventsTab.tsx
// 均有对应中文映射，防止新增动作/事件遗漏翻译导致原始英文 key 溢出表格。
func TestAuditAndEventLabelsCoverage(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	auditTSPath := filepath.Join(repoRoot, "web", "src", "lib", "audit.ts")
	auditTSBytes, err := os.ReadFile(auditTSPath)
	if err != nil {
		t.Fatalf("read %s: %v", auditTSPath, err)
	}
	feAudit := extractTSRecordKeys(string(auditTSBytes))

	eventsTSXPath := filepath.Join(repoRoot, "web", "src", "components", "logs", "EventsTab.tsx")
	eventsTSXBytes, err := os.ReadFile(eventsTSXPath)
	if err != nil {
		t.Fatalf("read %s: %v", eventsTSXPath, err)
	}
	feEvents := extractTSRecordKeys(string(eventsTSXBytes))

	masterDir := filepath.Join(repoRoot, "internal", "master")
	fset := token.NewFileSet()

	auditActions := map[string]string{}
	eventTypes := map[string]string{}
	actionKeyRe := regexp.MustCompile(`^[a-z][a-z0-9_]*\.[a-z0-9_.]+$`)

	err = filepath.WalkDir(masterDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		rel, _ := filepath.Rel(repoRoot, path)

		// Collect string constants declared in this file for resolving constant args
		fileConsts := map[string]string{}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := stringLiteral(vs.Values[i]); ok {
							fileConsts[name.Name] = lit
							if (strings.HasPrefix(name.Name, "Event") || strings.HasPrefix(name.Name, "eventType")) && actionKeyRe.MatchString(lit) {
								// Exclude alert-only event types in alerts package; focus on store/server/releasesync events table
								if !strings.HasPrefix(rel, filepath.Join("internal", "master", "alerts")) {
									eventTypes[lit] = rel
								}
							}
						}
					}
				}
			}
		}

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			var actionArgIdx int
			switch sel.Sel.Name {
			case "audit", "CreateAuditLog":
				actionArgIdx = 2
			case "recordAudit":
				// server.recordAudit(r, action, target, detail) -> idx 1
				// hub.recordAudit(action, target, detail, ip) -> idx 0
				if len(call.Args) > 1 {
					if lit, ok := resolveStringArg(call.Args[1], fileConsts); ok && actionKeyRe.MatchString(lit) {
						auditActions[lit] = rel
						return true
					}
				}
				actionArgIdx = 0
			default:
				return true
			}
			if len(call.Args) > actionArgIdx {
				if lit, ok := resolveStringArg(call.Args[actionArgIdx], fileConsts); ok && actionKeyRe.MatchString(lit) {
					auditActions[lit] = rel
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/master: %v", err)
	}

	if len(auditActions) < 80 {
		t.Fatalf("expected >= 80 backend audit actions, only found %d (scanner regression?)", len(auditActions))
	}

	var missingAudit []string
	for act, loc := range auditActions {
		if !feAudit[act] {
			missingAudit = append(missingAudit, act+" ("+loc+")")
		}
	}
	sort.Strings(missingAudit)
	if len(missingAudit) > 0 {
		t.Errorf("backend audit actions missing Chinese label in web/src/lib/audit.ts:\n  %s", strings.Join(missingAudit, "\n  "))
	}

	var missingEvents []string
	for ev, loc := range eventTypes {
		if !feEvents[ev] {
			missingEvents = append(missingEvents, ev+" ("+loc+")")
		}
	}
	sort.Strings(missingEvents)
	if len(missingEvents) > 0 {
		t.Errorf("backend system event types missing Chinese label in web/src/components/logs/EventsTab.tsx:\n  %s", strings.Join(missingEvents, "\n  "))
	}
}

func stringLiteral(expr ast.Expr) (string, bool) {
	bl, ok := expr.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func resolveStringArg(expr ast.Expr, consts map[string]string) (string, bool) {
	if s, ok := stringLiteral(expr); ok {
		return s, true
	}
	if id, ok := expr.(*ast.Ident); ok {
		if s, found := consts[id.Name]; found {
			return s, true
		}
	}
	return "", false
}

func extractTSRecordKeys(src string) map[string]bool {
	re := regexp.MustCompile(`'([a-z][a-z0-9_]*\.[a-z0-9_.]+)'\s*:`)
	out := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out[m[1]] = true
	}
	return out
}
