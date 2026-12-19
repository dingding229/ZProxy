package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestCodexAudit_H09_UpdateNodeQuotaActionNotifiesLandingAndRangeRelay 验证 H09（server 层）：
// 已超额的落地节点通过 PUT /api/nodes/{id} 双向切换 quota_action（none <-> disable_inbounds）时：
// 1. 落地节点自身 revision 递增；
// 2. 指向该落地节点的端口范围中转（port_span > 1）所在中转节点 revision 也同步递增。
func TestCodexAudit_H09_UpdateNodeQuotaActionNotifiesLandingAndRangeRelay(t *testing.T) {
	srv, st, cookie := newAudit4Server(t)
	ctx := context.Background()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "landing-h09", Address: "1.1.1.1", TokenHash: "tok-landing-h09"})
	if err != nil {
		t.Fatalf("create landing node: %v", err)
	}
	relay, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-h09", Address: "2.2.2.2", TokenHash: "tok-relay-h09"})
	if err != nil {
		t.Fatalf("create relay node: %v", err)
	}

	// 在落地节点创建一个入站，并在中转节点创建指向该入站的端口范围中转（port_span > 1）
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "hy2-landing",
		Name:         "hy2-landing",
		Protocol:     wire.ProtoHysteria2,
		Listen:       "::",
		Port:         20000,
		SettingsJSON: `{"port_hopping":"20000-20005"}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create landing inbound: %v", err)
	}
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO forwards (node_id, name, listen, port, port_span, network, targets, health_check, conn_log, udp_idle_sec, enabled, remark, relay_inbound_id, created_at, updated_at)
		 VALUES (?, 'range-relay', '0.0.0.0', 30000, 6, 'udp', '[]', 0, 0, 60, 1, '', ?, ?, ?)`,
		relay.ID, inb.ID, store.Now(), store.Now(),
	)
	if err != nil {
		t.Fatalf("insert range relay forward: %v", err)
	}

	// 将落地节点标记为已超额且当前动作 = none
	_, err = st.DB.ExecContext(ctx,
		`UPDATE nodes SET quota_bytes = 1000, quota_calib_bytes = 2000, quota_exceeded = 1, quota_action = ? WHERE id = ?`,
		store.QuotaActionNone, landing.ID,
	)
	if err != nil {
		t.Fatalf("mark landing exceeded: %v", err)
	}

	putNodeAction := func(action string) {
		t.Helper()
		payload := map[string]any{
			"name":              landing.Name,
			"address":           landing.Address,
			"enabled":           true,
			"quota_bytes":       1000,
			"quota_reset_day":   1,
			"quota_mode":        store.QuotaModeBoth,
			"quota_calib_bytes": 2000,
			"quota_action":      action,
		}
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPut, "/api/nodes/"+strconv.FormatInt(landing.ID, 10), bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("PUT /api/nodes/%d (%s) status=%d body=%s", landing.ID, action, rr.Code, rr.Body.String())
		}
	}

	// 方向 1：none -> disable_inbounds
	l0, _ := st.GetNode(ctx, landing.ID)
	r0, _ := st.GetNode(ctx, relay.ID)
	putNodeAction(store.QuotaActionDisableInbounds)
	l1, _ := st.GetNode(ctx, landing.ID)
	r1, _ := st.GetNode(ctx, relay.ID)
	if l1.Revision <= l0.Revision {
		t.Fatalf("landing revision must bump on none->disable_inbounds: %d -> %d", l0.Revision, l1.Revision)
	}
	if r1.Revision <= r0.Revision {
		t.Fatalf("range-relay revision must bump on none->disable_inbounds: %d -> %d", r0.Revision, r1.Revision)
	}

	// 方向 2：disable_inbounds -> none
	putNodeAction(store.QuotaActionNone)
	l2, _ := st.GetNode(ctx, landing.ID)
	r2, _ := st.GetNode(ctx, relay.ID)
	if l2.Revision <= l1.Revision {
		t.Fatalf("landing revision must bump on disable_inbounds->none: %d -> %d", l1.Revision, l2.Revision)
	}
	if r2.Revision <= r1.Revision {
		t.Fatalf("range-relay revision must bump on disable_inbounds->none: %d -> %d", r1.Revision, r2.Revision)
	}
}

// TestCodexAudit_M08_ConcurrentPutSettingsPreservesTrustedProxies 验证 M08：
// 并发 PUT /api/settings 分别修改 trusted_proxies 与 trusted_proxies_cloudflare 时，
// 运行态与数据库必须同时保留两项更新，不得因后写回滚覆盖先写。
func TestCodexAudit_M08_ConcurrentPutSettingsPreservesTrustedProxies(t *testing.T) {
	srv, _, cookie := newAudit4Server(t)

	doPut := func(body map[string]any) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("PUT /api/settings status=%d body=%s", rr.Code, rr.Body.String())
		}
	}

	// 多轮并发交替更新 trusted_proxies 与 trusted_proxies_cloudflare
	for round := 0; round < 20; round++ {
		wantProxy := "10.0.0." + strconv.Itoa(round+1)
		wantCF := round%2 == 0
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			doPut(map[string]any{"trusted_proxies": []string{wantProxy}})
		}()
		go func() {
			defer wg.Done()
			doPut(map[string]any{"trusted_proxies_cloudflare": wantCF})
		}()
		wg.Wait()

		if !srv.cfg.IsTrustedProxy(netip.MustParseAddr(wantProxy)) {
			t.Fatalf("round %d: runtime trusted_proxies lost update: %s not trusted", round, wantProxy)
		}
		gotCF := srv.cfg.IsTrustedProxy(netip.MustParseAddr("173.245.48.1"))
		if gotCF != wantCF {
			t.Fatalf("round %d: runtime trusted_proxies_cloudflare lost update: want %v, got %v", round, wantCF, gotCF)
		}
	}
}
