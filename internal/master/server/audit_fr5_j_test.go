package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/release"
	"zproxy/internal/wire"
)

func TestFR5R507LegacyCompatibleDispatchAndBoundMultiArchValidation(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	ctx := context.Background()

	// 准备多架构 manifest
	dlDir := filepath.Join(srv.cfg.DownloadDir(), "agent", "1.3.0")
	if err := os.MkdirAll(dlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mf := release.Manifest{
		Version:   "1.3.0",
		CreatedAt: time.Now().Unix(),
		Files: map[string]release.ManifestFile{
			"linux-amd64": {URL: "zproxy-agent-linux-amd64", SHA256: strings.Repeat("a", 64), Size: 100},
			"linux-arm64": {URL: "zproxy-agent-linux-arm64", SHA256: strings.Repeat("b", 64), Size: 100},
		},
	}
	raw, _ := json.Marshal(mf)
	if err := os.WriteFile(filepath.Join(dlDir, "manifest.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. 未声明 upgrade.bind.v1 的旧节点：nodeSupportsUpgradeBind 返回 false（走旧版兼容模式，不拒派）
	legacyNode, err := srv.store.CreateNode(ctx, "legacy-node", "127.0.0.1", "hash-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.store.UpdateNodeCapabilities(ctx, legacyNode.ID, []string{wire.CapUpgradeV2}); err != nil {
		t.Fatal(err)
	}
	legacyNode, _ = srv.store.GetNode(ctx, legacyNode.ID)
	if srv.nodeSupportsUpgradeBind(legacyNode) {
		t.Fatalf("R5-07: node with only upgrade.v2 must NOT be treated as upgrade.bind.v1")
	}

	// 2. 离线节点派发（2c）：返回 ErrNodeOffline 且绝不留下占槽记录
	if _, err := srv.dispatchNodeUpgrade(ctx, legacyNode.ID, "1.3.0", strings.Repeat("c", 64)); !errors.Is(err, hub.ErrNodeOffline) {
		t.Fatalf("FR5-J 2c: expected ErrNodeOffline for offline node, got %v", err)
	}
	if _, err := srv.store.GetLatestAgentUpgrade(ctx, legacyNode.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FR5-J 2c: offline dispatch must NOT create an occupying upgrade row, got err=%v", err)
	}

	// 3. 声明了 upgrade.bind.v1 的节点通过能力检查，但缺少 sysinfo.arch 且为多架构清单时仍拒派（保持强绑定）
	newNode, err := srv.store.CreateNode(ctx, "new-node", "127.0.0.2", "hash-new")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.store.UpdateNodeCapabilities(ctx, newNode.ID, []string{wire.CapUpgradeV2, wire.CapUpgradeBindV1}); err != nil {
		t.Fatal(err)
	}
	newNode, _ = srv.store.GetNode(ctx, newNode.ID)
	if !srv.nodeSupportsUpgradeBind(newNode) {
		t.Fatalf("R5-07: node declaring upgrade.bind.v1 should pass capability check")
	}
	// 注：离线先返回 ErrNodeOffline；直接验证 resolveExpectedBinarySHA256 返回空（多架构缺 arch）
	if sha := srv.resolveExpectedBinarySHA256(ctx, newNode.ID, "1.3.0"); sha != "" {
		t.Fatalf("R5-07: expected empty expectedSHA for multi-arch manifest without node arch, got %q", sha)
	}
}

func TestFR5J2bCancelAgentUpgradeReleasesSlotAndAudits(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	ctx := context.Background()
	node, err := srv.store.CreateNode(ctx, "node-cancel", "127.0.0.1", "hash-cancel")
	if err != nil {
		t.Fatal(err)
	}
	instID := srv.store.CurrentDBInstanceID()

	// 创建处于 installed（观察期占槽）的任务
	rec, err := srv.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "1.3.0", store.UpgradeStateInstalled, "installed",
		"uid-cancel-1", instID, strings.Repeat("a", 64),
	)
	if err != nil {
		t.Fatal(err)
	}

	// 取消前无法再创建新任务
	if _, err := srv.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "1.3.1", store.UpgradeStateDownloading, "blocked",
		"uid-cancel-2", instID, strings.Repeat("b", 64),
	); !errors.Is(err, store.ErrUpgradeInProgress) {
		t.Fatalf("expected ErrUpgradeInProgress before cancel, got %v", err)
	}

	// 调用 POST /api/upgrades/{id}/cancel 释放槽
	req := httptest.NewRequest(http.MethodPost, "/api/upgrades/1/cancel", strings.NewReader(`{"reason":"stuck in observation"}`))
	req.SetPathValue("id", "1")
	rr := httptest.NewRecorder()
	srv.handleCancelAgentUpgrade(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("FR5-J 2b: expected 200 on cancel, got %d body=%s", rr.Code, rr.Body.String())
	}

	after, err := srv.store.GetAgentUpgradeByID(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != store.UpgradeStateFailed || after.FinishedAt == 0 || !strings.Contains(after.Message, "stuck in observation") {
		t.Fatalf("FR5-J 2b: expected failed with finished_at>0 after cancel, got %+v", after)
	}

	// 再次取消已终态任务必须返回 409
	req2 := httptest.NewRequest(http.MethodPost, "/api/upgrades/1/cancel", nil)
	req2.SetPathValue("id", "1")
	rr2 := httptest.NewRecorder()
	srv.handleCancelAgentUpgrade(rr2, req2)
	if rr2.Code != http.StatusConflict {
		t.Fatalf("FR5-J 2b: expected 409 on already-finished cancel, got %d body=%s", rr2.Code, rr2.Body.String())
	}

	// 释放后可立即再次创建新升级任务！
	rec2, err := srv.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "1.3.1", store.UpgradeStateDownloading, "dispatched after cancel",
		"uid-cancel-2", instID, strings.Repeat("b", 64),
	)
	if err != nil || rec2.ID <= rec.ID {
		t.Fatalf("FR5-J 2b: expected new upgrade allowed after cancel, rec2=%+v err=%v", rec2, err)
	}
}

func TestFR5R508TransactionalActiveSlotIncludesInstalledAndBlocksConcurrentDispatch(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	ctx := context.Background()
	node, err := srv.store.CreateNode(ctx, "node-r508", "127.0.0.1", "hash-r508")
	if err != nil {
		t.Fatal(err)
	}
	instID := srv.store.CurrentDBInstanceID()

	// 1. installed 必须纳入排他槽，禁止在观察期内二次派发覆盖 .prev
	rec1, err := srv.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "1.3.0", store.UpgradeStateInstalled, "installed on disk",
		"uid-r508-1", instID, strings.Repeat("a", 64),
	)
	if err != nil {
		t.Fatalf("create installed upgrade: %v", err)
	}
	if !isUpgradeActiveInProgress(rec1, store.Now()+3600) {
		t.Fatalf("R5-08: installed state must be treated as active in-progress")
	}
	if _, err := srv.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "1.3.1", store.UpgradeStateDownloading, "second dispatch",
		"uid-r508-2", instID, strings.Repeat("b", 64),
	); !errors.Is(err, store.ErrUpgradeInProgress) {
		t.Fatalf("R5-08: expected ErrUpgradeInProgress while installed task exists, got %v", err)
	}

	// 终态后槽位释放
	if err := srv.store.UpdateAgentUpgradeState(ctx, rec1.ID, store.UpgradeStateSucceeded, "confirmed", true); err != nil {
		t.Fatal(err)
	}

	// 2. 并发事务竞争同一节点任务槽：严格只有一个成功，其余返回 ErrUpgradeInProgress
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		okCount  int
		dupCount int
	)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, cerr := srv.store.CreateAgentUpgradeWithBindingForInstance(
				ctx, instID, node.ID, "1.3.2", store.UpgradeStateDownloading, "concurrent",
				"uid-concurrent-"+string(rune('a'+idx)), instID, strings.Repeat("c", 64),
			)
			mu.Lock()
			defer mu.Unlock()
			if cerr == nil {
				okCount++
			} else if errors.Is(cerr, store.ErrUpgradeInProgress) {
				dupCount++
			}
		}(i)
	}
	wg.Wait()
	if okCount != 1 || dupCount != 5 {
		t.Fatalf("R5-08: expected exactly 1 slot winner and 5 ErrUpgradeInProgress, got ok=%d dup=%d", okCount, dupCount)
	}
}

func TestFR5R518UpgradeMessageAndConflictNoteSanitizedAndUTF8Bounded(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	ctx := context.Background()
	node, err := srv.store.CreateNode(ctx, "node-r518", "127.0.0.1", "hash-r518")
	if err != nil {
		t.Fatal(err)
	}
	instID := srv.store.CurrentDBInstanceID()

	rec, err := srv.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "1.3.0", store.UpgradeStateInstalled, "installed",
		"uid-r518", instID, strings.Repeat("d", 64),
	)
	if err != nil {
		t.Fatal(err)
	}
	// 先落盘 succeeded，再上报带合成凭据与超长多字节 UTF-8 的冲突终态
	tr, err := srv.store.TransitionAgentUpgradeStateTx(ctx, store.UpgradeTransitionInput{
		UpgradeID:       rec.ID,
		TaskUID:         "uid-r518",
		DBInstanceID:    instID,
		NodeID:          node.ID,
		Version:         "1.3.0",
		Phase:           wire.UpgradePhaseConfirmed,
		TargetState:     store.UpgradeStateSucceeded,
		Message:         "Bearer synthetic-secret-token-xyz " + strings.Repeat("中", 260),
		Finished:        true,
		BinarySHA256:    strings.Repeat("d", 64),
		Generation:      "gen-r518",
		CurrentDBInstID: instID,
	})
	if err != nil || tr.Status != store.UpgradeTransitionApplied {
		t.Fatalf("apply confirmed: status=%s err=%v", tr.Status, err)
	}
	if strings.Contains(tr.Record.Message, "synthetic-secret-token-xyz") {
		t.Fatalf("R5-18: secret token leaked into stored message: %q", tr.Record.Message)
	}
	if !utf8.ValidString(tr.Record.Message) || len(tr.Record.Message) > 512 {
		t.Fatalf("R5-18: message not valid UTF-8 or exceeds 512 bytes: len=%d valid=%v", len(tr.Record.Message), utf8.ValidString(tr.Record.Message))
	}

	// 冲突终态写入 conflict_note：必须脱敏且按 UTF-8 截断
	trConflict, err := srv.store.TransitionAgentUpgradeStateTx(ctx, store.UpgradeTransitionInput{
		UpgradeID:       rec.ID,
		TaskUID:         "uid-r518",
		DBInstanceID:    instID,
		NodeID:          node.ID,
		Version:         "1.3.0",
		Phase:           wire.UpgradePhaseRolledBack,
		TargetState:     store.UpgradeStateRolledBack,
		Message:         "https://admin:synpass123@panel.example/dl?token=synquery999 " + strings.Repeat("汉", 260),
		Finished:        true,
		BinarySHA256:    strings.Repeat("d", 64),
		Generation:      "gen-r518",
		CurrentDBInstID: instID,
	})
	if err != nil || trConflict.Status != store.UpgradeTransitionConflict {
		t.Fatalf("expected conflict status, got %s err=%v", trConflict.Status, err)
	}
	if strings.Contains(trConflict.Record.ConflictNote, "synpass123") || strings.Contains(trConflict.Record.ConflictNote, "synquery999") {
		t.Fatalf("R5-18: secret leaked into conflict_note: %q", trConflict.Record.ConflictNote)
	}
	if !utf8.ValidString(trConflict.Record.ConflictNote) || len(trConflict.Record.ConflictNote) > 512 {
		t.Fatalf("R5-18: conflict_note not valid UTF-8 or exceeds 512 bytes: len=%d", len(trConflict.Record.ConflictNote))
	}

	// API 出口双重清洗验证：即使库里已有脏数据，handleGetNodeUpgrade 返回也必须脱敏
	_, err = srv.store.DB.ExecContext(ctx, `UPDATE agent_upgrades SET message = ? WHERE id = ?`,
		"raw Authorization: Bearer synthetic-db-leak-777", rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/nodes/1/upgrade", nil)
	req.SetPathValue("id", "1")
	rr := httptest.NewRecorder()
	srv.handleGetNodeUpgrade(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("handleGetNodeUpgrade status=%d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "synthetic-db-leak-777") {
		t.Fatalf("R5-18: API output leaked unsanitized DB secret: %s", rr.Body.String())
	}
}
