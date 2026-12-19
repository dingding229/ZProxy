package archtest

import (
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// DML only. Ignore UPSERT's DO UPDATE SET and trigger/DDL clauses. This is a
// write inventory, not an SQL parser. Validate known owners at each detected write.
const tableName = `(?:main\.)?["` + "`" + `\[]?([a-z_]\w*)["` + "`" + `\]]?`

var writeTable = regexp.MustCompile(`(?i)\b(?:(?:(?:insert(?:\s+or\s+\w+)?|replace)\s+into|delete\s+from)\s+` + tableName + `|update(?:\s+or\s+\w+)?\s+` + tableName + `(?:\s+as\s+\w+)?\s+set\b)`)

var tableOwners = map[string]string{
	"admins":               modules + "auth",
	"admin_recovery_codes": modules + "auth",
	"sessions":             modules + "auth",
	"users":                modules + "users",
	"user_sessions":        modules + "users",
	"user_ports":           modules + "users",
	"user_recovery_codes":  modules + "users",
	"user_batch_requests":  modules + "users",

	"certificates":        modules + "certs",
	"acme_accounts":       modules + "certs",
	"dns_credentials":     modules + "certs",
	"outbounds":           modules + "routing",
	"route_rules":         modules + "routing",
	"route_sets":          modules + "routing",
	"warp_accounts":       modules + "routing",
	"geodata":             modules + "routing",
	"ip_lists":            modules + "ipcontrol",
	"ip_list_nodes":       modules + "ipcontrol",
	"ip_blocks":           modules + "ipcontrol",
	"ip_block_nodes":      modules + "ipcontrol",
	"ip_block_candidates": modules + "ipcontrol",
	"known_client_ips":    modules + "ipcontrol",
	"audit_logs":          modules + "ops",
	"events":              modules + "ops",
	"error_logs":          modules + "ops",
	"alert_channels":      modules + "ops",
	"alert_rules":         modules + "ops",
	"alert_deliveries":    modules + "ops",
}

func (r *report) recordSQL(pkg string, n ast.Node, fset *token.FileSet) {
	add := func(table string) {
		if r.tables[pkg] == nil {
			r.tables[pkg] = make(map[string]bool)
		}
		table = strings.ToLower(table)
		r.tables[pkg][table] = true
		if owner, ok := tableOwners[table]; ok && owner != pkg {
			r.violations = append(r.violations, fmt.Sprintf("%s: %s writes %s owned by %s", fset.Position(n.Pos()), pkg, table, owner))
		}
	}
	switch v := n.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return
		}
		s, err := strconv.Unquote(v.Value)
		if err != nil {
			return
		}
		for _, match := range writeTable.FindAllStringSubmatch(s, -1) {
			if match[1] != "" {
				add(match[1])
			} else {
				add(match[2])
			}
		}
	case *ast.CallExpr:
		// Batch deletes build SQL dynamically. Attribute literal tables to the callers.
		fn, ok := v.Fun.(*ast.SelectorExpr)
		if !ok || (fn.Sel.Name != "deleteBatched" && fn.Sel.Name != "DeleteBatched") || len(v.Args) < 2 {
			return
		}
		if lit, ok := v.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if name, err := strconv.Unquote(lit.Value); err == nil {
				add(name)
			}
		}
	}
}

func (r report) logSQL(t *testing.T) {
	for _, pkg := range slices.Sorted(maps.Keys(r.tables)) {
		tables := slices.Sorted(maps.Keys(r.tables[pkg]))
		t.Logf("SQL writes: %s (%d): %s", pkg, len(tables), strings.Join(tables, ", "))
	}
}
