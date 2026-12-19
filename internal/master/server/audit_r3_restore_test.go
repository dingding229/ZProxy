package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/backup"
	"zproxy/internal/master/store"
)

// TestAuditR3_N06_StaleInstanceRestoreRejected 验证 N06：
// 恢复请求（文件恢复、上传恢复、远端恢复）携带鉴权时的 db_instance_id；
// 若在取得恢复排他权前另一次恢复已完成（实例 ID 变更），必须直接拒绝且不产生任何副作用。
func TestAuditR3_N06_StaleInstanceRestoreRejected(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	fi1, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual(1): %v", err)
	}
	inst1 := st.CurrentDBInstanceID()

	// 完成另一次恢复，使数据库进入新实例 inst2
	if _, err := bk.RestoreFromFile(ctx, fi1.Name); err != nil {
		t.Fatalf("RestoreFromFile(1->2): %v", err)
	}
	inst2 := st.CurrentDBInstanceID()
	if inst2 == "" || inst2 == inst1 {
		t.Fatalf("expected rotated db_instance_id, inst1=%q inst2=%q", inst1, inst2)
	}

	// 在 inst2 写入标记用户，验证被拒的旧实例恢复不会覆盖或生成新的 pre-restore 备份
	if _, err := st.CreateUser(ctx, store.User{
		Name: "inst2-marker", Enabled: true, SubToken: "tok-m2", UUID: "u-m2",
		SSKey: "ss-m2", AnyTLSPass: "at-m2", SocksUser: "su-m2", SocksPass: "sp-m2",
		SnellPSK: "sn-m2", ShadowTLSPass: "st-m2",
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	beforeFiles, _ := bk.List()

	// 1. 服务端文件恢复：旧实例 ID 必须返回 ErrStaleDBInstance
	if _, err := bk.RestoreFromFileWithInstance(ctx, fi1.Name, inst1); !errors.Is(err, backup.ErrStaleDBInstance) {
		t.Fatalf("RestoreFromFileWithInstance expected ErrStaleDBInstance, got %v", err)
	}

	// 2. 上传流恢复：旧实例 ID 必须返回 ErrStaleDBInstance
	if _, err := bk.RestoreFromReaderWithInstance(ctx, bytes.NewReader([]byte("dummy")), inst1); !errors.Is(err, backup.ErrStaleDBInstance) {
		t.Fatalf("RestoreFromReaderWithInstance expected ErrStaleDBInstance, got %v", err)
	}

	// 3. 远端恢复：旧实例 ID 必须返回 ErrStaleDBInstance
	if _, err := bk.RestoreFromRemoteWithInstance(ctx, fi1.Name+".zenc", "passphrase1234", inst1); !errors.Is(err, backup.ErrStaleDBInstance) {
		t.Fatalf("RestoreFromRemoteWithInstance expected ErrStaleDBInstance, got %v", err)
	}

	// 4. HTTP 恢复接口在鉴权后、执行恢复前发生另一次恢复，必须返回 401 且不产生副作用
	cookie := r2LoginCookie(t, srv, "adminpass")
	var once sync.Once
	srv.afterAuthHook = func() {
		once.Do(func() {
			if _, rerr := bk.RestoreFromFile(ctx, fi1.Name); rerr != nil {
				t.Errorf("concurrent RestoreFromFile in hook: %v", rerr)
			}
		})
	}
	defer func() { srv.afterAuthHook = nil }()

	body, _ := json.Marshal(map[string]string{"name": fi1.Name, "password": "adminpass"})
	req := httptest.NewRequest(http.MethodPost, "/api/backups/restore", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale-instance HTTP restore, got %d %s", rr.Code, rr.Body.String())
	}

	// 验证步骤 1-3 未创建额外 pre-restore 备份（步骤 4 的并发恢复会创建 1 份）
	afterFiles, _ := bk.List()
	if len(afterFiles) > len(beforeFiles)+1 {
		t.Fatalf("rejected stale restore should not create pre-restore backup: before=%d after=%d", len(beforeFiles), len(afterFiles))
	}
}

// TestAuditR3_N07_BgJobsAndGetSideEffectsInstanceChecked 验证 N07：
// 1. 恢复前取消并排空旧代次有状态后台作业；
// 2. 写事务与发送节点升级命令前校验 db_instance_id，旧实例不得写新库；
// 3. 订阅访问记录与门户会话 touch 在写事务内校验 db_instance_id。
func TestAuditR3_N07_BgJobsAndGetSideEffectsInstanceChecked(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	// 创建节点与用户，保存备份
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-n07", Address: "tok-hash-n07"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{
		Name: "u-n07", Enabled: true, SubToken: "tok-n07", UUID: "uuid-n07",
		SSKey: "ss-n07", AnyTLSPass: "at-n07", SocksUser: "su-n07", SocksPass: "sp-n07",
		SnellPSK: "sn-n07", ShadowTLSPass: "st-n07",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	fi, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	oldInstID := st.CurrentDBInstanceID()
	oldGen := st.RestoreGeneration()

	// 启动一个模拟后台升级作业并登记到 bgJobs
	jobCtx, jobDone, ok := srv.bgJobs.TryStart("batch_upgrade")
	if !ok {
		t.Fatalf("expected bgJobs.TryStart to succeed")
	}
	cancelledCh := make(chan struct{})
	go func() {
		defer jobDone()
		<-jobCtx.Done()
		close(cancelledCh)
	}()

	// 触发恢复：必须自动取消并排空旧代次后台作业
	if _, err := bk.RestoreFromFile(ctx, fi.Name); err != nil {
		t.Fatalf("RestoreFromFile: %v", err)
	}
	select {
	case <-cancelledCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected old-generation background job to be cancelled during restore")
	}

	// 旧实例 ID 调用升级派发、升级状态更新、订阅拉取记录、门户会话 touch 均必须返回 ErrDBInstanceMismatch
	if _, err := srv.dispatchNodeUpgradeForInstance(ctx, oldInstID, oldGen, true, node.ID, "1.0.0", "sha"); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("dispatchNodeUpgradeForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if _, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, oldInstID, node.ID, "1.0.0", store.UpgradeStateDownloading, "stale", "", "", ""); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("CreateAgentUpgradeForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if err := st.UpdateAgentUpgradeStateForInstance(ctx, oldInstID, 1, store.UpgradeStateFailed, "stale", true); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("UpdateAgentUpgradeStateForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if err := st.RecordSubFetchForInstance(ctx, oldInstID, u.ID, "127.0.0.1", "ua", "uri"); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("RecordSubFetchForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
	if err := st.TouchUserSessionForInstance(ctx, oldInstID, 1, store.Now()); !errors.Is(err, store.ErrDBInstanceMismatch) {
		t.Fatalf("TouchUserSessionForInstance expected ErrDBInstanceMismatch, got %v", err)
	}
}

// TestAuditR3_N18_MaintenanceDrainTimeoutAndBoundedBodyPreRead 验证 N18：
// 1. 维护排空拥有独立截止时间，超时取消维护并恢复正常服务，错误中包含未排空的操作类别；
// 2. 写请求先有界读取请求体，超限请求体在进入写屏障前即被 413 拒绝。
func TestAuditR3_N18_MaintenanceDrainTimeoutAndBoundedBodyPreRead(t *testing.T) {
	srv, _, _ := newR2BarrierTestServer(t)
	srv.writeBarrier.drainTimeout = 80 * time.Millisecond

	release, ok := srv.writeBarrier.AcquireCategory("admin_write")
	if !ok {
		t.Fatalf("AcquireCategory failed")
	}

	// 传入无超时的 context.Background()，验证维护排空仍按独立截止时间超时
	err := srv.writeBarrier.BeginMaintenance(context.Background())
	if !errors.Is(err, ErrRestoreDrainTimeout) {
		release()
		t.Fatalf("expected ErrRestoreDrainTimeout, got %v", err)
	}
	if !strings.Contains(err.Error(), "admin_write=1") {
		release()
		t.Fatalf("expected remaining category admin_write=1 in error, got %v", err)
	}

	// 超时取消维护后，服务立即恢复允许新写请求获取屏障
	release2, ok2 := srv.writeBarrier.AcquireCategory("admin_login")
	if !ok2 {
		release()
		t.Fatalf("expected service to resume accepting writes after drain timeout")
	}
	release2()
	release()

	// 超大请求体在进入写屏障前即返回 413（即便此时 writeBarrier 处于 maintaining）
	cookie := r2LoginCookie(t, srv, "adminpass")
	srv.writeBarrier.mu.Lock()
	srv.writeBarrier.maintaining = true
	srv.writeBarrier.mu.Unlock()
	defer srv.writeBarrier.EndMaintenance()

	bigBody := bytes.Repeat([]byte("a"), int(defaultMaxBodyBytes)+128)
	req := httptest.NewRequest(http.MethodPost, "/api/users", bytes.NewReader(bigBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 before entering writeBarrier, got %d %s", rr.Code, rr.Body.String())
	}
}
