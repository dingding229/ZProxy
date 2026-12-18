package snell

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestProdFixAuditRoot(t *testing.T) {
	allowCurrentUIDAsRootOwner(t)
	root := makeTraversableRoot(t)
	restricted := filepath.Join(root, "usr", "local")
	if err := os.MkdirAll(restricted, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(restricted, 0o700); err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(restricted, "lib", "zproxy-agent", "snell-audit")
	work := filepath.Join(root, "var", "lib", "zproxy-agent-audit")
	src := filepath.Join(restricted, "snell-v6")
	if err := os.WriteFile(src, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	m := &Manager{audit: &AuditController{}, log: slog.New(slog.NewTextHandler(&logs, nil))}
	spec := wire.InboundSpec{Tag: "demo", AccessLog: true}
	resolve := func() (string, error, *wire.InboundError) {
		return m.resolveAuditExecBin(spec, 6, src, primary, work, make(map[auditBinCacheKey]auditBinCacheVal))
	}
	dst, err, w := resolve()
	if err != nil || w != nil || !strings.HasPrefix(dst, filepath.Join(work, ".exec")+"/") || !canAuditUIDExec(dst) {
		t.Fatalf("fallback: %v %v", err, w)
	}
	if next, err, _ := resolve(); err != nil || next != dst {
		t.Fatal("fallback path drift")
	}
	if fi, err := os.Stat(restricted); err != nil || fi.Mode().Perm() != 0o700 || !strings.Contains(logs.String(), restricted) {
		t.Fatal("ancestor permission changed or missing diagnostic")
	}
	if err := os.Chmod(filepath.Join(work, ".exec"), 0o777); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		got, e, warn := resolve()
		if got != src || e == nil || warn == nil {
			t.Fatal("expected non-audit fallback")
		}
	}
	if strings.Count(logs.String(), "level=WARN") != 1 {
		t.Fatal("expected exactly one warning")
	}
}

func TestProdFixUID(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.1:4000")
	dst := netip.MustParseAddrPort("198.51.100.2:443")
	uid := AuditBaseUID + 1
	line := func(local, remote string, id uint32) string {
		return fmt.Sprintf("0: %s:0FA0 %s 01 0 0 0 %d 0 42\n", local, remote, id)
	}
	var tcp socketUIDMatch
	if err := tcp.scan(strings.NewReader(line("0000000000000000FFFF0000010200C0", "0000000000000000FFFF0000026433C6:01BB", uid)), "tcp", true, src, dst); err != nil || !tcp.found || tcp.uid != uid {
		t.Fatal("IPv4-mapped TCP tuple")
	}
	var udp socketUIDMatch
	rows := line("00000000", "00000000:0000", uid) + line("010200C0", "036433C6:01BB", uid+1)
	if err := udp.scan(strings.NewReader(rows), "udp", false, src, dst); err != nil || udp.ambiguous || udp.uid != uid {
		t.Fatal("unconnected UDP and unrelated connected peer")
	}
	if err := udp.scan(strings.NewReader(line("010200C0", "026433C6:01BB", uid+1)), "udp", false, src, dst); err != nil || !udp.ambiguous {
		t.Fatal("multiple UIDs must not be guessed")
	}
	for _, reason := range []string{"not_found", "ambiguous", "uid_unknown", "proc_error"} {
		calls := 0
		got, why := lookupWithRetry("tcp", src, dst, func(string, netip.AddrPort, netip.AddrPort) (uint32, string) {
			calls++
			if calls == 1 {
				return 0, reason
			}
			return uid, ""
		})
		if reason == "not_found" {
			if calls != 2 || got != uid || why != "" {
				t.Fatal("transient match")
			}
		} else if calls != 1 || why != reason {
			t.Fatal("unsafe retry", reason)
		}
	}
}
