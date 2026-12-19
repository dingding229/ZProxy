package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/store"
)

func TestExtNodePortalManual(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := t.Context()
	user := func(name string) store.User {
		u, err := st.CreateUser(ctx, store.User{Name: name, UUID: name, SubToken: name, SocksUser: name, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		u.ExtSourcesAllowed = "allow"
		u.ExtMergeEnabled = true
		return u
	}
	a, b := user("Demo HK"), user("Demo IX")
	content := "Demo HK = socks5, example.com, 1080\nDemo IX = socks5, example.com, 1081"
	enc, err := srv.extSub.EncryptString(content)
	if err != nil {
		t.Fatal(err)
	}
	src, err := st.CreateUserExtSourceWithLimit(ctx, store.UserExtSource{UserID: a.ID, Name: "Demo HK", Kind: "manual", ContentEnc: enc, Enabled: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.extSub.ParseManualSourceSync(ctx, src, content, extsub.Options{}); err != nil {
		t.Fatal(err)
	}
	rows, err := srv.extSub.ManageNodes(ctx, a.ID, src.ID, nil, false)
	if err != nil || len(rows) != 2 {
		t.Fatalf("preview: %v", err)
	}
	edit := func(u store.User, action string, want int, keys ...string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"keys": keys})
		rr := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/portal/ext-sources", strings.NewReader(string(body)))
		req.SetPathValue("id", strconv.FormatInt(src.ID, 10))
		srv.portalManageNodes(rr, req, u, action)
		if rr.Code != want {
			t.Fatalf("%s got %d want %d", action, rr.Code, want)
		}
	}
	edit(b, "remove", 404, rows[0].Key)
	edit(a, "remove", 409, rows[0].Key, "unknown")
	edit(a, "remove", 200, rows[0].Key, rows[1].Key)
	edit(b, "restore", 404, rows[0].Key)
	check := func(count int) {
		t.Helper()
		cur, err := st.GetUserExtSource(ctx, a.ID, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		dto := srv.toExtSourceDetailDTO(cur)
		if dto.RemovedCount != 2-count || cur.NodeCount != count || len(extsub.ParseContent([]byte(dto.Content)).Nodes) != count {
			t.Fatalf("manual content/count mismatch after edit, want %d", count)
		}
		merged, err := srv.buildUserNodesWithExternal(ctx, a)
		if err != nil || len(buildSubOrderItems(merged)) != count {
			t.Fatalf("subscription order after edit: count=%d err=%v", len(merged), err)
		}
	}
	check(0)
	edit(a, "restore", 200, rows[1].Key)
	check(1)
	edit(a, "restore", 200, rows[0].Key)
	check(2)
}
