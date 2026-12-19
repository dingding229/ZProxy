package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	adminauth "zproxy/internal/master/mod/auth"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

// TestAuditR4_H08_AdminGETRejectedAcrossRestore 验证 H08：
// 管理员 GET 请求在鉴权后、获取读代次票前若发生数据库恢复切换（新库中同 ID 对应不同用户），
// 必须重新鉴权并拒绝旧会话（401），响应不得包含新库用户数据。
func TestAuditR4_H08_AdminGETRejectedAcrossRestore(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	// 在 DB-B 中创建 ID=1 的用户 bob-dbB 并备份
	uB, err := st.CreateUser(ctx, store.User{
		Name: "bob-dbB", Enabled: true, SubToken: "tok-bob-b", UUID: "u-bob-b",
		SSKey: "ss-bob-b", AnyTLSPass: "at-bob-b", SocksUser: "su-bob-b", SocksPass: "sp-bob-b",
		SnellPSK: "sn-bob-b", ShadowTLSPass: "st-bob-b",
	})
	if err != nil {
		t.Fatalf("CreateUser(DB-B): %v", err)
	}
	fiB, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual(DB-B): %v", err)
	}

	// 将当前库改为 DB-A（同 ID=1，不同身份 alice-dbA）
	if _, err := st.UpdateUserWithSubEntries(ctx, uB.ID, "alice-dbA", "", uB.Enabled, ""); err != nil {
		t.Fatalf("UpdateUser(DB-A): %v", err)
	}

	// 登录 DB-A 获取管理员会话
	cookie := r2LoginCookie(t, srv, "adminpass")

	// 在 afterAuthHook 中执行恢复到 DB-B
	srv.afterAuthHook = func() {
		srv.afterAuthHook = nil
		if _, rerr := bk.RestoreFromFile(ctx, fiB.Name); rerr != nil {
			t.Errorf("RestoreFromFile(DB-B): %v", rerr)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/users/1", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale admin GET after restore, got %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "bob-dbB") {
		t.Fatalf("response must not leak new-DB user data")
	}
}

// TestAuditR4_H08_ReadTicketReleasedBeforeResponseWrite 验证 H08：
// releaseBeforeWriteRW 在写入响应头/体前释放读代次票，避免慢客户端接收响应时阻塞维护排空。
func TestAuditR4_H08_ReadTicketReleasedBeforeResponseWrite(t *testing.T) {
	srv, _, _ := newR2BarrierTestServer(t)

	release, ok := srv.writeBarrier.AcquireCategory("portal_get")
	if !ok {
		t.Fatalf("AcquireCategory(portal_get) failed")
	}

	rec := httptest.NewRecorder()
	rw := adminauth.ReleaseBeforeWrite(rec, release)

	// 持票期间 BeginMaintenance 无法立即完成；调用 WriteHeader 后应立即释放票并让维护排空成功
	maintDone := make(chan error, 1)
	go func() {
		maintDone <- srv.writeBarrier.BeginMaintenance(context.Background())
	}()

	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-maintDone:
		t.Fatalf("BeginMaintenance finished while read ticket still held: %v", err)
	default:
	}

	// 写入响应头前自动释放读票
	rw.WriteHeader(http.StatusOK)
	select {
	case err := <-maintDone:
		if err != nil {
			t.Fatalf("BeginMaintenance failed after WriteHeader released ticket: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("BeginMaintenance did not unblock after WriteHeader released read ticket")
	}
	srv.writeBarrier.EndMaintenance()
}

// TestAuditR4_H08_DerivedWritesRejectStaleInstance 验证 H08：
// 门户会话清理/touch、无效订阅封禁/事件以及订阅拉取 IP 记录在换库后携带旧 db_instance_id 时，
// 必须在写事务内拒绝，不得向新库写入任何记录或删除新库会话。
func TestAuditR4_H08_DerivedWritesRejectStaleInstance(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	// 创建用户与备份（DB-B）
	u, err := st.CreateUser(ctx, store.User{
		Name: "user-same-id", Enabled: true, LoginEnabled: true, SubToken: "tok-h08", UUID: "u-h08",
		SSKey: "ss-h08", AnyTLSPass: "at-h08", SocksUser: "su-h08", SocksPass: "sp-h08",
		SnellPSK: "sn-h08", ShadowTLSPass: "st-h08",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	fiB, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	instOld := st.CurrentDBInstanceID()

	// 恢复到新实例 DB-B
	if _, err := bk.RestoreFromFile(ctx, fiB.Name); err != nil {
		t.Fatalf("RestoreFromFile: %v", err)
	}
	instNew := st.CurrentDBInstanceID()
	if instNew == instOld {
		t.Fatalf("expected new db_instance_id after restore")
	}

	// 在新库中创建一条门户会话（验证旧实例删除/touch 不会影响它）
	newTokenHash := auth.HashToken("new-db-portal-token")
	sess, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		TokenHash:  newTokenHash,
		UserID:     u.ID,
		IP:         "198.51.100.1",
		UserAgent:  "test",
		CreatedAt:  store.Now(),
		ExpiresAt:  store.Now() + 3600,
		LastSeenAt: store.Now() - 120,
	})
	if err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}

	// 1. 旧实例 ID 删除/touch 门户会话必须返回 ErrDBInstanceMismatch，新库会话原样保留
	if err := st.DeleteUserSessionByHashForInstance(ctx, instOld, newTokenHash); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("DeleteUserSessionByHashForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if err := st.TouchUserSessionForInstance(ctx, instOld, sess.ID, store.Now()); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("TouchUserSessionForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	gotSess, err := st.GetUserSessionByHash(ctx, newTokenHash)
	if err != nil {
		t.Fatalf("new-DB portal session was unexpectedly deleted: %v", err)
	}
	if gotSess.LastSeenAt != sess.LastSeenAt {
		t.Fatalf("new-DB portal session LastSeenAt was unexpectedly modified")
	}

	// 2. 旧实例 ID 写入订阅 IP 封禁、事件与拉取来源 IP 必须被拒绝且新库无写入
	if _, err := st.UpsertSubIPBanForInstance(ctx, instOld, store.SubIPBan{
		IP: "203.0.113.9", Reason: "brute_force_token", Source: "auto", Attempts: 5, ExpiresAt: store.Now() + 600,
	}); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("UpsertSubIPBanForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if err := st.CreateEventForInstance(ctx, instOld, eventTypeSubIPBanned, 0, 0, 0, map[string]any{"ip": "203.0.113.9"}); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("CreateEventForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if err := st.UpsertSubFetchIPForInstance(ctx, instOld, u.ID, "203.0.113.9", "US", "clash", false); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("UpsertSubFetchIPForInstance expected ErrDBInstanceMismatch, got %v", err)
	}

	bans, err := st.ListActiveSubIPBans(ctx, store.Now())
	if err != nil {
		t.Fatalf("ListActiveSubIPBans: %v", err)
	}
	if len(bans) != 0 {
		t.Fatalf("expected 0 bans in new DB, got %d", len(bans))
	}
	evts, _, err := st.ListEvents(ctx, store.EventFilter{Type: eventTypeSubIPBanned, Limit: 10})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(evts) != 0 {
		t.Fatalf("expected 0 sub_ip_banned events in new DB, got %d", len(evts))
	}
	fetchIPs, err := st.ListSubFetchIPs(ctx, u.ID, 0)
	if err != nil {
		t.Fatalf("ListSubFetchIPs: %v", err)
	}
	if len(fetchIPs) != 0 {
		t.Fatalf("expected 0 sub_fetch_ips in new DB, got %d", len(fetchIPs))
	}
	_ = srv
}
