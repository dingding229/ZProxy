package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

func TestUserPwdPortal(t *testing.T) {
	srv, st := newInternalTestServer(t)
	ctx := t.Context()
	srv.portal.BcryptCost = bcrypt.MinCost
	var logs bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	first, second := rand.Text(), rand.Text()
	var responses bytes.Buffer
	var id int64
	name := "Demo HK"
	send := func(password string, status int) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"name": name, "portal_password": password})
		if err != nil {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/users", bytes.NewReader(body))
		if id == 0 {
			srv.usersHTTP().HandleCreateUser(rr, req)
		} else {
			req.Method = "PUT"
			req.SetPathValue("id", strconv.FormatInt(id, 10))
			srv.usersHTTP().HandleUpdateUser(rr, req)
		}
		if rr.Code != status {
			t.Fatalf("user response %d want %d", rr.Code, status)
		}
		responses.Write(rr.Body.Bytes())
		if status == 201 {
			var result struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil || result.ID == 0 {
				t.Fatal("missing user ID")
			}
			id = result.ID
		}
	}
	send("short", 400)
	send(strings.Repeat("界", 25), 400)
	send(first, 201)
	get := func() store.User {
		u, err := st.GetUser(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	old := get()
	if !old.LoginEnabled || bcrypt.CompareHashAndPassword([]byte(old.PasswordHash), []byte(first)) != nil {
		t.Fatal("portal not enabled with valid bcrypt hash")
	}
	session := rand.Text()
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{UserID: id, TokenHash: session, IP: "192.0.2.10", CreatedAt: store.Now(), ExpiresAt: store.Now() + 600}); err != nil {
		t.Fatal(err)
	}
	send("", 200)
	send("short", 400)
	if cur := get(); cur.PasswordHash != old.PasswordHash || cur.CredentialVersion != old.CredentialVersion {
		t.Fatal("blank/invalid edit changed credentials")
	}
	if _, err := st.GetUserSessionByHash(ctx, session); err != nil {
		t.Fatal("blank edit revoked session")
	}
	send(second, 200)
	cur := get()
	if !cur.LoginEnabled || cur.CredentialVersion <= old.CredentialVersion || bcrypt.CompareHashAndPassword([]byte(cur.PasswordHash), []byte(second)) != nil {
		t.Fatal("password reset failed")
	}
	if _, err := st.GetUserSessionByHash(ctx, session); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("old session not revoked")
	}

	// 给未启用门户的旧用户设置密码，不应隐式开通登录。
	id, name = 0, "Demo MO"
	send("", 201)
	blank := get()
	if blank.LoginEnabled || blank.PasswordHash != "" {
		t.Fatal("blank password enabled portal or stored a hash")
	}
	send(first, 200)
	disabled := get()
	if disabled.LoginEnabled || bcrypt.CompareHashAndPassword([]byte(disabled.PasswordHash), []byte(first)) != nil {
		t.Fatal("password reset must preserve disabled portal")
	}
	audit, err := st.ListAuditLogs(ctx, 20, 0)
	if err != nil || len(audit) < 5 {
		t.Fatal("missing audit records")
	}
	var set, reset int
	for _, record := range audit {
		var flags struct {
			Set   bool `json:"password_set"`
			Reset bool `json:"password_reset"`
		}
		if err := json.Unmarshal([]byte(record.DetailJSON), &flags); err != nil {
			t.Fatal(err)
		}
		if record.Action == "user.create" && flags.Set {
			set++
		}
		if record.Action == "user.update" && flags.Reset {
			reset++
		}
	}
	if set != 1 || reset != 2 {
		t.Fatalf("unexpected audit flags: set=%d reset=%d", set, reset)
	}
	data, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{first, second, old.PasswordHash, cur.PasswordHash, disabled.PasswordHash} {
		if strings.Contains(responses.String(), v) || strings.Contains(logs.String(), v) || bytes.Contains(data, []byte(v)) {
			t.Fatal("portal credential leaked")
		}
	}
}

func TestUserPwdPlanExpiry(t *testing.T) {
	srv, st := newInternalTestServer(t)
	ctx := t.Context()
	user, err := st.CreateUser(ctx, store.User{Name: "Demo HK", Enabled: true, UUID: "demo", SocksUser: "demo", SubToken: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{Name: "Demo GZ", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, DurationDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	send := func(fields map[string]int64, status int, want int64) {
		t.Helper()
		target := id
		if id == 0 {
			target = user.ID
			fields["plan_id"] = plan.ID
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/user-plans", bytes.NewReader(body))
		r.SetPathValue("id", strconv.FormatInt(target, 10))
		if id == 0 {
			srv.handleCreateUserPlan(rr, r)
		} else {
			srv.handleRenewUserPlan(rr, r)
		}
		if rr.Code != status {
			t.Fatalf("plan %d: status %d want %d", id, rr.Code, status)
		}
		if status >= 400 {
			return
		}
		var got store.UserPlan
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || got.ID == 0 || got.ExpiresAt != want {
			t.Fatalf("plan id=%d expires=%d want %d err=%v", got.ID, got.ExpiresAt, want, err)
		}
		id = got.ID
	}
	now := store.Now()
	date := now + 360000
	send(map[string]int64{"expires_at": now - 1}, 400, 0)
	send(map[string]int64{"expires_at": now}, 400, 0)
	send(map[string]int64{"expires_at": store.MaxPlanExpiryUnix + 1}, 400, 0)
	send(map[string]int64{"expires_at": date}, 201, date)
	send(map[string]int64{"expires_at": now - 1}, 400, 0)
	send(map[string]int64{"expires_at": now}, 400, 0)
	send(map[string]int64{"expires_at": store.MaxPlanExpiryUnix + 1}, 400, 0)
	send(map[string]int64{"days": 1, "expires_at": date}, 400, 0)
	send(map[string]int64{"expires_at": date + 1234}, 200, date+1234)
	send(map[string]int64{"days": 1}, 200, date+1234+86400)
	send(map[string]int64{}, 200, date+1234+31*86400)
	send(map[string]int64{"expires_at": 0}, 200, 0)
	id = 0
	send(map[string]int64{"expires_at": 0}, 201, 0)
}
