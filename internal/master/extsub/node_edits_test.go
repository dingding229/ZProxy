package extsub

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"zproxy/internal/master/store"
)

func TestExtNodeURLRefresh(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewService(st, t.TempDir(), nil)
	u, err := st.CreateUser(ctx, store.User{Name: "Demo HK", Enabled: true, UUID: "demo", SocksUser: "demo", SubToken: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	u.ExtMergeEnabled = true
	u.ExtSourcesAllowed = "allow"
	src, err := st.CreateUserExtSourceWithLimit(ctx, store.UserExtSource{UserID: u.ID, Name: "Demo HK", Kind: "url", Enabled: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func(name string) {
		t.Helper()
		cur, err := st.GetUserExtSource(ctx, u.ID, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		body := []byte("Demo " + name + " = socks5, example.com, 1080, demo, demo-a\nDemo IX = socks5, example.com, 1080, demo, demo-b")
		if err := s.parseAndSaveCacheIfMatch(ctx, st.CurrentDBInstanceID(), u.ID, src.ID, cur.ConfigGen, store.Now(), body, "demo", sourceOptions(cur)); err != nil {
			t.Fatal(err)
		}
	}
	refresh("HK")
	rows, err := s.ManageNodes(ctx, u.ID, src.ID, nil, false)
	if err != nil || len(rows) != 2 || rows[0].Key == "" || rows[0].Key == rows[1].Key || strings.Contains(rows[0].Key, "demo") {
		t.Fatalf("keys: %v rows=%d", err, len(rows))
	}
	keys := []string{rows[0].Key}
	if _, err := s.ManageNodes(ctx, u.ID, src.ID, keys, false); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.SaveExtSourceFetchSuccessIfMatch(ctx, st.CurrentDBInstanceID(), u.ID, src.ID, src.ConfigGen, store.Now(), "", "", "", 0, 0); err != nil || ok {
		t.Fatal("old refresh overwrote edit")
	}
	refresh("GZ")
	if ok, err := s.ReprocessSourceFromRawCache(ctx, src); err != nil || !ok {
		t.Fatalf("reprocess: %v", err)
	}
	nodes, _, _ := s.LoadMergedExternalNodesForUser(ctx, u)
	if len(nodes) != 1 || nodes[0].Name != "Demo IX" {
		t.Fatal("removed node reappeared after refresh or rename")
	}
	rows, err = s.ManageNodes(ctx, u.ID, src.ID, nil, false)
	if err != nil || len(rows) != 2 || !rows[1].Removed || rows[1].Name != "Demo GZ" {
		t.Fatal("removed node missing from recovery list")
	}
	if _, err = s.ManageNodes(ctx, u.ID, src.ID, keys, true); err != nil {
		t.Fatal(err)
	}
	nodes, _, _ = s.LoadMergedExternalNodesForUser(ctx, u)
	if len(nodes) != 2 || nodes[0].Name != "Demo GZ" {
		t.Fatal("restore did not update subscription immediately")
	}
}

func TestExtNodeLimit(t *testing.T) {
	removed := map[string]bool{}
	for i := range MaxRemovedNodes {
		removed[strconv.Itoa(i)] = true
	}
	if err := changeRemoved(removed, map[string]bool{"demo": true}, []string{"demo"}, false); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("expected exclusion limit")
	}
}

func TestExtNodeManualFormats(t *testing.T) {
	text := "Demo HK = socks5, example.com, 1080\nDemo IX = socks5, example.com, 1081"
	for kind, body := range map[string]string{
		"lines":  "[Proxy]\n" + text + "\n[Rule]\nFINAL,Demo IX",
		"base64": base64.StdEncoding.EncodeToString([]byte(text)),
		"yaml":   "proxies:\n  - {name: Demo HK, type: socks5, server: example.com, port: 1080}\n  - {name: Demo IX, type: socks5, server: example.com, port: 1081}",
		"json":   `{"outbounds":[{"type":"direct"},{"tag":"Demo HK","type":"socks","server":"example.com","server_port":1080},{"tag":"Demo IX","type":"socks","server":"example.com","server_port":1081}]}`,
	} {
		t.Run(kind, func(t *testing.T) {
			b := ParseContent([]byte(body))
			if len(b.positions) != 2 {
				t.Fatalf("parsed positions %v", b.positions)
			}
			next, err := trimManual(body, map[int]bool{b.positions[0]: true}, true)
			if err != nil {
				t.Fatal(err)
			}
			b = ParseContent([]byte(next))
			if len(b.Nodes) != 1 || b.Nodes[0].Port != 1081 {
				t.Fatal("wrong retained node")
			}
		})
	}
}
