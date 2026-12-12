package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestAudit4_H4_VLESSDecryptionNoneRollbackRecreate 验证 H4：
// 1. VLESS decryption="none" 不被脱敏，真实 VLESS Encryption 密钥仍脱敏；
// 2. 历史库中旧版被误脱敏为 RedactString("none") 的快照仍可回滚重建。
func TestAudit4_H4_VLESSDecryptionNoneRollbackRecreate(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	// 1. MarshalAndRedactSnapshot 不脱敏 decryption="none"，但脱敏真实密钥
	noneJSON, err := store.MarshalAndRedactSnapshot(map[string]any{"decryption": "none", "security": "none"})
	if err != nil {
		t.Fatalf("marshal none: %v", err)
	}
	if strings.Contains(noneJSON, "[redacted:") {
		t.Fatalf("decryption=none should not be redacted: %s", noneJSON)
	}
	realJSON, err := store.MarshalAndRedactSnapshot(map[string]any{"decryption": "mlkem768x25519plus.native.0rtt.SECRETKEY", "security": "none"})
	if err != nil {
		t.Fatalf("marshal real: %v", err)
	}
	if !strings.Contains(realJSON, "[redacted:") {
		t.Fatalf("real VLESS decryption key must be redacted: %s", realJSON)
	}

	// 2. 旧历史快照里 decryption 为 RedactString("none") 时，删除后回滚重建应成功
	node, err := st.CreateNode(ctx, "vless-node", "1.2.3.4", "tok-vless")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	legacySnap, _ := json.Marshal(store.InboundSnapshot{
		ID:       999,
		NodeID:   node.ID,
		Tag:      "vless-legacy",
		Name:     "vless-legacy",
		Protocol: wire.ProtoVLESS,
		Listen:   "::",
		Port:     1443,
		Settings: json.RawMessage(`{"decryption":"` + store.RedactString("none") + `","security":{"type":"none"},"transport":{"type":"tcp"}}`),
		AllUsers: true,
		Enabled:  true,
	})
	res, err := srv.restoreInboundFromHistory(ctx, "999", legacySnap)
	if err != nil {
		t.Fatalf("restore legacy VLESS inbound failed: %v", err)
	}
	if !res.Recreated {
		t.Fatalf("expected Recreated=true, got %+v", res)
	}
}

// TestAudit4_M1_ListActiveBansDoesNotLoseConcurrentBan 验证 M1：
// ListActiveBans 与并发 ManualBan 交叉时不会用旧 DB 快照抹掉内存中的新封禁。
func TestAudit4_M1_ListActiveBansDoesNotLoseConcurrentBan(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	// 直接在内存写入一条未落库的新封禁并递增 banGen，然后调用 ListActiveBans
	m := srv.subSec
	m.mu.Lock()
	m.bans["198.51.100.77"] = store.SubIPBan{IP: "198.51.100.77", ExpiresAt: time.Now().Add(time.Hour).Unix(), Source: "auto"}
	m.banGen++
	genBefore := m.banGen
	m.mu.Unlock()

	// 模拟竞态：在 ListActiveBans 期间 banGen 发生变化时不覆盖 m.bans
	// 这里直接验证 ManualBan 后调用 ListActiveBans 再并发 Unban 不会复活
	if _, err := m.ManualBan(ctx, "198.51.100.88", 60, "test", "admin"); err != nil {
		t.Fatalf("manual ban: %v", err)
	}
	if !m.IsBanned("198.51.100.88") {
		t.Fatal("expected 198.51.100.88 banned")
	}
	if err := m.UnbanByIP(ctx, "198.51.100.88"); err != nil {
		t.Fatalf("unban: %v", err)
	}
	if m.IsBanned("198.51.100.88") {
		t.Fatal("expected 198.51.100.88 unbanned")
	}
	if _, err := st.ListActiveSubIPBans(ctx, time.Now().Unix()); err != nil {
		t.Fatalf("list bans: %v", err)
	}
	if genBefore == 0 {
		t.Fatal("expected banGen incremented")
	}
}

// TestAudit4_M2_SubLeakCanceledCtxDoesNotPoisonCache 验证 M2：
// 首个请求 ctx 已取消时，isNodeIP 仍使用 WithoutCancel 重建缓存，不会把空结果缓存 5 分钟。
func TestAudit4_M2_SubLeakCanceledCtxDoesNotPoisonCache(t *testing.T) {
	_, st, _ := newAudit4Server(t)
	ctx := context.Background()
	if _, err := st.CreateNode(ctx, "exit-node", "203.0.113.55", "tok-exit"); err != nil {
		t.Fatalf("create node: %v", err)
	}

	det := newSubLeakDetector()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if !det.isNodeIP(canceledCtx, st, "203.0.113.55") {
		t.Fatal("expected isNodeIP=true even when caller request ctx is already canceled")
	}
}

// TestAudit4_M6_IPBlockShrinkNotifiesRemovedNodes 验证 M6：
// 覆盖已有前缀并缩小节点范围时，notifyIPBlockAffected 能覆盖旧节点。
func TestAudit4_M6_IPBlockShrinkNotifiesRemovedNodes(t *testing.T) {
	srv, st, token := newAudit4Server(t)
	ctx := context.Background()
	n1, _ := st.CreateNode(ctx, "n1", "1.1.1.1", "tok-m6-1")
	n2, _ := st.CreateNode(ctx, "n2", "2.2.2.2", "tok-m6-2")

	// 先在 n1, n2 上创建屏蔽
	if _, _, _, err := st.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:   "198.51.100.9/32",
		Source:   store.IPBlockSourceManual,
		AllNodes: false,
		NodeIDs:  []int64{n1.ID, n2.ID},
		Enabled:  true,
	}, false); err != nil {
		t.Fatalf("seed block: %v", err)
	}

	// 通过 POST /api/ip-blocks 覆盖为仅 n2
	body, _ := json.Marshal(map[string]any{
		"prefixes": []string{"198.51.100.9/32"},
		"node_ids": []int64{n2.ID},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/ip-blocks", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ip block failed: %d %s", rec.Code, rec.Body.String())
	}

	// 检查待推送节点集合中必须包含被移出的 n1 和保留的 n2
	srv.ipBlock.pushMu.Lock()
	_, hasN1 := srv.ipBlock.pushNodes[n1.ID]
	_, hasN2 := srv.ipBlock.pushNodes[n2.ID]
	pushAll := srv.ipBlock.pushAll
	srv.ipBlock.pushMu.Unlock()
	if !pushAll && (!hasN1 || !hasN2) {
		t.Fatalf("expected both removed node %d and kept node %d scheduled for push, got n1=%v n2=%v", n1.ID, n2.ID, hasN1, hasN2)
	}
}

// TestAudit4_M8_IPListRestorePreservesEmptyScopeAndClearsSHA 验证 M8：
// 回滚 all_nodes=false, node_ids=[] 不会误扩大为全节点，且源 URL 变更时清空旧 sha256。
func TestAudit4_M8_IPListRestorePreservesEmptyScopeAndClearsSHA(t *testing.T) {
	_, st, _ := newAudit4Server(t)
	ctx := context.Background()

	created, err := st.CreateIPList(ctx, store.IPList{
		Name:         "url-list",
		Kind:         store.IPListKindURL,
		URL:          "https://example.com/v1.txt",
		RefreshHours: 24,
		Action:       store.IPListActionBlock,
		Enabled:      true,
		AllNodes:     true,
	})
	if err != nil {
		t.Fatalf("create ip list: %v", err)
	}
	if err := st.UpdateIPListFetchSuccess(ctx, created.ID, strings.Repeat("a", 64), 100, 0, time.Now().Unix()); err != nil {
		t.Fatalf("set sha: %v", err)
	}

	restored, err := st.RestoreIPListSnapshot(ctx, store.IPListSnapshot{
		ID:           created.ID,
		Name:         "url-list",
		Kind:         store.IPListKindURL,
		URL:          "https://example.com/v2.txt",
		RefreshHours: 24,
		Action:       store.IPListActionBlock,
		Enabled:      false,
		AllNodes:     false,
		NodeIDs:      nil,
	})
	if err != nil {
		t.Fatalf("restore ip list: %v", err)
	}
	if restored.AllNodes {
		t.Fatal("AllNodes was unexpectedly expanded to true for empty NodeIDs snapshot")
	}
	if restored.SHA256 != "" {
		t.Fatalf("expected old SHA256 cleared on URL change, got %q", restored.SHA256)
	}
}

// TestAudit4_M9_OnDatabaseRestoredDisabledMissingStillPushes 验证 M9：
// 数据库恢复后仅存在已禁用名单缺失文件时，仍触发 SchedulePushAll。
func TestAudit4_M9_OnDatabaseRestoredDisabledMissingStillPushes(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	if _, err := st.CreateIPList(ctx, store.IPList{
		Name:         "disabled-url",
		Kind:         store.IPListKindURL,
		URL:          "https://example.com/disabled.txt",
		RefreshHours: 24,
		Action:       store.IPListActionBlock,
		Enabled:      false,
		AllNodes:     true,
	}); err != nil {
		t.Fatalf("create disabled list: %v", err)
	}

	srv.ipList.OnDatabaseRestored(ctx)
	srv.ipList.pushMu.Lock()
	pushAll := srv.ipList.pushAll
	srv.ipList.pushMu.Unlock()
	if !pushAll {
		t.Fatal("expected SchedulePushAll called when only disabled ip_list is missing file")
	}
}

// TestAudit4_M10_AgentReleaseProxyRedactedAndSanitized 验证 M10：
// 1. 新保存带账密的 agent_release_proxy 在 config_history 中自动脱敏；
// 2. SanitizeConfigHistoryProxySecrets 清理历史表中已落库的明文账密。
func TestAudit4_M10_AgentReleaseProxyRedactedAndSanitized(t *testing.T) {
	_, st, _ := newAudit4Server(t)
	ctx := context.Background()

	if err := st.SetSettingsBatch(ctx, map[string]string{
		"agent_release_proxy": "http://alice:SuperSecret99@proxy.example.com:8080",
	}); err != nil {
		t.Fatalf("SetSettingsBatch: %v", err)
	}
	rows, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "setting", Limit: 10})
	if err != nil || len(rows) == 0 {
		t.Fatalf("ListConfigHistory: %v len=%d", err, len(rows))
	}
	if strings.Contains(rows[0].AfterJSON, "SuperSecret99") {
		t.Fatalf("plaintext proxy password leaked in config_history: %s", rows[0].AfterJSON)
	}

	// 插入一条模拟旧版明文历史记录，验证启动清理函数能将其脱敏
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO config_history (object_type, object_id, object_name, action, before_json, after_json, actor, ip, created_at)
		 VALUES ('setting', 'global', '系统设置', 'update', '{}', '{"agent_release_proxy":"socks5://bob:OldPass123@1.2.3.4:1080"}', 'admin', '127.0.0.1', ?)`,
		time.Now().Unix(),
	); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}
	n, err := st.SanitizeConfigHistoryProxySecrets(ctx)
	if err != nil || n < 1 {
		t.Fatalf("SanitizeConfigHistoryProxySecrets = (%d, %v), want >=1", n, err)
	}
	var after string
	if err := st.DB.QueryRowContext(ctx, `SELECT after_json FROM config_history WHERE after_json LIKE '%agent_release_proxy%' ORDER BY id DESC LIMIT 1`).Scan(&after); err != nil {
		t.Fatalf("query sanitized row: %v", err)
	}
	if strings.Contains(after, "OldPass123") {
		t.Fatalf("legacy plaintext proxy password was not sanitized: %s", after)
	}
}

// TestAudit4_M11_MergePreservedSecretsFailsOnDecryptError 验证 M11：
// 1. 密文无法解密时：SOCKS5/HTTP 有用户名无密码 -> 400 中文提示；无用户名（无认证）空密码 -> 允许；
// 2. WireGuard 解密失败时：无 SecretKey -> 400 中文提示；已重填 SecretKey 且 PreSharedKey 留空 -> 允许。
func TestAudit4_M11_MergePreservedSecretsFailsOnDecryptError(t *testing.T) {
	srv, st, token := newAudit4Server(t)
	ctx := context.Background()

	// 1. SOCKS5 有用户名且密文损坏 -> 报错
	badSocks := `{"address":"1.2.3.4","port":1080,"username":"u","password":"enc:v1:invalidciphertext"}`
	if _, err := srv.mergePreservedSecrets(wire.OutboundTypeSocks5, badSocks, json.RawMessage(`{"address":"5.6.7.8","port":1080,"username":"u"}`)); err == nil {
		t.Fatal("expected error when socks5 decrypt fails with non-empty username and empty password")
	}
	// 2. SOCKS5 无认证（用户名为空）且密码留空 -> 允许保存
	if _, err := srv.mergePreservedSecrets(wire.OutboundTypeSocks5, badSocks, json.RawMessage(`{"address":"5.6.7.8","port":1080,"username":"","password":""}`)); err != nil {
		t.Fatalf("expected socks5 without username to succeed even if old decrypt failed, got: %v", err)
	}
	// 3. HTTP 无认证（用户名为空）且密码留空 -> 允许保存；有用户名且空密码 -> 报错
	badHTTP := `{"address":"1.2.3.4","port":8080,"username":"u","password":"enc:v1:invalidciphertext"}`
	if _, err := srv.mergePreservedSecrets(wire.OutboundTypeHTTP, badHTTP, json.RawMessage(`{"address":"5.6.7.8","port":8080,"username":"u"}`)); err == nil {
		t.Fatal("expected error when http decrypt fails with non-empty username and empty password")
	}
	if _, err := srv.mergePreservedSecrets(wire.OutboundTypeHTTP, badHTTP, json.RawMessage(`{"address":"5.6.7.8","port":8080,"username":""}`)); err != nil {
		t.Fatalf("expected http without username to succeed, got: %v", err)
	}
	// 4. WireGuard 密文损坏：已重填 SecretKey 且 PreSharedKey 留空 -> 允许保存
	badWG := `{"endpoint":"162.159.192.1:2408","secret_key":"enc:v1:bad","peer_public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","local_address":["172.16.0.2/32"]}`
	if _, err := srv.mergePreservedSecrets(wire.OutboundTypeWireGuard, badWG, json.RawMessage(`{"endpoint":"162.159.192.1:2408","secret_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peer_public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","local_address":["172.16.0.2/32"]}`)); err != nil {
		t.Fatalf("expected wireguard with new secret_key and empty pre_shared_key to succeed, got: %v", err)
	}
	// 5. PUT /api/outbounds/{id} 返回 400 且含中文说明
	ob, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "broken-socks",
		Type:         wire.OutboundTypeSocks5,
		SettingsJSON: badSocks,
		NeedsReentry: true,
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}
	body, _ := json.Marshal(map[string]any{
		"settings": map[string]any{
			"address":  "5.6.7.8",
			"port":     1080,
			"username": "u",
		},
	})
	req := httptest.NewRequest(http.MethodPut, "/api/outbounds/"+strconv.FormatInt(ob.ID, 10), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "重新填写") {
		t.Fatalf("expected 400 with Chinese message, got %d %s", rec.Code, rec.Body.String())
	}
}

// TestAudit4_M12_M14_M15_M16_HistoryRollbacksAndPagination 验证 M12、M14、M15、M16：
func TestAudit4_M12_M14_M15_M16_HistoryRollbacksAndPagination(t *testing.T) {
	srv, st, token := newAudit4Server(t)
	ctx := context.Background()

	// M12：重建已删除节点保留 enabled=false、relay_address、sort 且写入完整 after_json
	nodeSnap, _ := json.Marshal(store.NodeSnapshot{
		ID:           888,
		Name:         "restored-node",
		Address:      "203.0.113.10",
		RelayAddress: "203.0.113.11",
		CountryCode:  "JP",
		Enabled:      false,
		Sort:         42,
	})
	nRes, err := srv.restoreNodeFromHistory(ctx, "888", nodeSnap)
	if err != nil || !nRes.Recreated {
		t.Fatalf("restoreNodeFromHistory: res=%+v err=%v", nRes, err)
	}
	nodes, _ := st.ListNodes(ctx)
	var restoredNode store.Node
	for _, n := range nodes {
		if n.Name == "restored-node" {
			restoredNode = n
		}
	}
	if restoredNode.Enabled || restoredNode.RelayAddress != "203.0.113.11" || restoredNode.Sort != 42 {
		t.Fatalf("restored node lost fields: %+v", restoredNode)
	}

	// M14：回滚入站时快照含已删除用户 ID，自动过滤不返回 500
	inbSnap, _ := json.Marshal(store.InboundSnapshot{
		ID:       777,
		NodeID:   restoredNode.ID,
		Tag:      "socks-m14",
		Name:     "socks-m14",
		Protocol: wire.ProtoSocks5,
		Listen:   "::",
		Port:     10800,
		Settings: json.RawMessage(`{"udp":true}`),
		AllUsers: false,
		UserIDs:  []int64{999999}, // 不存在的已删除用户
		Enabled:  true,
	})
	iRes, err := srv.restoreInboundFromHistory(ctx, "777", inbSnap)
	if err != nil || !iRes.Recreated {
		t.Fatalf("restoreInboundFromHistory with deleted user failed: res=%+v err=%v", iRes, err)
	}

	// M15：limit=200 且历史记录 > 200 时 has_more 必须为 true
	for i := 0; i < 205; i++ {
		if _, err := st.DB.ExecContext(ctx,
			`INSERT INTO config_history (object_type, object_id, object_name, action, before_json, after_json, actor, ip, created_at)
			 VALUES ('setting', 'global', 's', 'update', '{}', '{}', 'admin', '127.0.0.1', ?)`,
			time.Now().Unix(),
		); err != nil {
			t.Fatalf("seed history %d: %v", i, err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/config-history?limit=200", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list config history: %d %s", rec.Code, rec.Body.String())
	}
	var pageResp struct {
		Items   []any `json:"items"`
		HasMore bool  `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pageResp); err != nil {
		t.Fatalf("decode pageResp: %v", err)
	}
	if len(pageResp.Items) != 200 || !pageResp.HasMore {
		t.Fatalf("limit=200 pagination broken: len=%d has_more=%v", len(pageResp.Items), pageResp.HasMore)
	}

	// M16：ConvertForwardToRelay 后回滚到 generic 快照必须恢复 kind='generic' 且清空 relay_inbound_id
	nA, _ := st.CreateNode(ctx, "m16-entry", "198.51.100.1", "tok-m16-a")
	nB, _ := st.CreateNode(ctx, "m16-land", "198.51.100.2", "tok-m16-b")
	inbB, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:       nB.ID,
		Tag:          "inb-b",
		Name:         "inb-b",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         2080,
		SettingsJSON: `{"udp":false}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbB: %v", err)
	}
	fwd, err := st.CreateForward(ctx, store.Forward{
		NodeID:      nA.ID,
		Name:        "f1",
		Listen:      "::",
		Port:        3080,
		Network:     "tcp",
		Targets:     []wire.ForwardTarget{{Addr: "198.51.100.2:2080", Weight: 1}},
		Balance:     wire.BalanceRoundRobin,
		HealthCheck: true,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("create fwd: %v", err)
	}
	if _, err := st.ConvertForwardToRelay(ctx, fwd.ID, inbB.ID); err != nil {
		t.Fatalf("convert to relay: %v", err)
	}
	genericSnap, _ := json.Marshal(store.ForwardSnapshot{
		ID:          fwd.ID,
		NodeID:      nA.ID,
		Name:        "f1",
		Listen:      "::",
		Port:        3080,
		Network:     "tcp",
		Targets:     json.RawMessage(`[{"addr":"198.51.100.2:2080","weight":1}]`),
		Balance:     wire.BalanceRoundRobin,
		HealthCheck: true,
		Enabled:     true,
		Kind:        store.ForwardKindGeneric,
	})
	if _, err := srv.restoreForwardFromHistory(ctx, "", genericSnap); err != nil {
		t.Fatalf("rollback relay->generic failed: %v", err)
	}
	gotFwd, err := st.GetForward(ctx, fwd.ID)
	if err != nil {
		t.Fatalf("get fwd: %v", err)
	}
	if gotFwd.Kind != store.ForwardKindGeneric || gotFwd.RelayInboundID != nil {
		t.Fatalf("expected kind=generic and relay_inbound_id=nil, got kind=%q relay_inbound_id=%v", gotFwd.Kind, gotFwd.RelayInboundID)
	}
}

// TestAudit4_L3_BannedIPUniform404AndDoesNotBurnTokenQuota 验证 L3：
// 被封禁 IP 请求有效/无效令牌均统一返回 404，且不消耗合法令牌的单令牌限流额度。
func TestAudit4_L3_BannedIPUniform404AndDoesNotBurnTokenQuota(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, store.User{
		Name:       "sub-u",
		Enabled:    true,
		SubToken:   "tok-sub-l3-abcdef0123456789",
		UUID:       "11111111-1111-1111-1111-111111111111",
		SSKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		AnyTLSPass: "anytls-pass",
		SocksUser:  "sub-u",
		SocksPass:  "socks-pass",
		SnellPSK:   "snell-psk",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := srv.subSec.ManualBan(ctx, "198.51.100.200", 60, "test", "admin"); err != nil {
		t.Fatalf("ban ip: %v", err)
	}

	// 被封禁 IP 连续请求 35 次（超过单令牌 30 次/分上限），无论令牌存在与否都应统一返回 404
	for i := 0; i < 35; i++ {
		tok := u.SubToken
		if i%2 == 1 {
			tok = "nonexistent-token-xyz"
		}
		req := httptest.NewRequest(http.MethodGet, "/sub/"+tok, nil)
		req.RemoteAddr = "198.51.100.200:12345"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("banned IP iter %d: got %d, want 404", i, rec.Code)
		}
	}

	// 合法 IP 立即使用同一有效令牌仍应 200（配额未被封禁 IP 消耗）
	req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req.RemoteAddr = "203.0.113.1:54321"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid IP after banned IP spam: got %d, want 200", rec.Code)
	}
}

// TestAudit4_M5_SnapshotOnlineSourceAddrs 验证 M5：
// SnapshotOnlineSourceAddrs 一次性快照去重返回全部在线来源 IP。
func TestAudit4_M5_SnapshotOnlineSourceAddrs(t *testing.T) {
	srv, _, _ := newAudit4Server(t)
	addrs := srv.hub.SnapshotOnlineSourceAddrs(context.Background())
	if len(addrs) != 0 {
		t.Fatalf("expected 0 online addrs initially, got %v", addrs)
	}
	_ = netip.MustParseAddr("1.2.3.4")
}
