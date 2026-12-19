package store

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// TestAudit4_H2_ReplaceDBConcurrentWritesAndCancelRollback 验证 H2：
// 1. 并发写入下 swap 完成后即使请求 ctx 被取消（如管理员关闭页面），独立迁移与恢复后 Ping 仍使用 WithoutCancel 完成，恢复成功；
// 2. 迁移失败时在连接池暂停态安全回滚到原库；
// 3. rollbackAfterResume 遇到 drain 超时时中止回滚不碰文件，且自动恢复连接池使数据库仍可正常查询。
func TestAudit4_H2_ReplaceDBConcurrentWritesAndCancelRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "main.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	if err := st.SetSetting(ctx, "marker", "original"); err != nil {
		t.Fatalf("set marker: %v", err)
	}

	// 准备一份合法备份文件（marker="original"）
	bakPath := filepath.Join(dir, "backup.db")
	if err := st.VacuumInto(ctx, bakPath); err != nil {
		t.Fatalf("backup: %v", err)
	}
	// 更新主库 marker="current"，便于验证恢复与回滚结果
	if err := st.SetSetting(ctx, "marker", "current"); err != nil {
		t.Fatalf("update marker: %v", err)
	}

	// 场景 1：并发写入下执行 ReplaceDB，swap 后立即取消请求 ctx -> 恢复仍必须成功（marker="original"）
	stopWriters := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for {
			select {
			case <-stopWriters:
				return
			default:
				_ = st.SetSetting(context.Background(), "concurrent_tick", "1")
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	savedOrig := filepath.Join(dir, "orig.bak")
	cancelCtx, cancel := context.WithCancel(context.Background())
	var rollbackCalled atomic.Bool
	err = st.ReplaceDBWithCommit(cancelCtx, func(p string) error {
		if err := copyFile(p, savedOrig); err != nil {
			return err
		}
		if err := copyFile(bakPath, p); err != nil {
			return err
		}
		// 模拟管理员在 swap 后关闭页面（请求 ctx 取消），不应误触发回滚
		cancel()
		return nil
	}, func(p string) error {
		rollbackCalled.Store(true)
		return copyFile(savedOrig, p)
	}, nil, nil)
	close(stopWriters)
	writerWG.Wait()

	if err != nil {
		t.Fatalf("expected ReplaceDB to succeed even if request ctx canceled after swap, got: %v", err)
	}
	if rollbackCalled.Load() {
		t.Fatal("rollback should not be triggered when request ctx canceled after swap")
	}
	val, err := st.GetSetting(context.Background(), "marker")
	if err != nil || val != "original" {
		t.Fatalf("after restore marker = (%q, %v), want (original, nil)", val, err)
	}

	// 场景 2：swap 写入损坏文件导致迁移失败 -> 暂停态安全回滚到原库
	corruptPath := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corruptPath, []byte("not-a-sqlite-file"), 0o600); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	var rbOnCorrupt atomic.Bool
	err = st.ReplaceDBWithCommit(context.Background(), func(p string) error {
		if err := copyFile(p, savedOrig); err != nil {
			return err
		}
		return copyFile(corruptPath, p)
	}, func(p string) error {
		rbOnCorrupt.Store(true)
		return copyFile(savedOrig, p)
	}, nil, nil)
	if err == nil || !rbOnCorrupt.Load() {
		t.Fatalf("expected migrate failure + rollback, got err=%v rollback=%v", err, rbOnCorrupt.Load())
	}
	val, err = st.GetSetting(context.Background(), "marker")
	if err != nil || val != "original" {
		t.Fatalf("after corrupt rollback marker = (%q, %v), want (original, nil)", val, err)
	}

	// 场景 3：rollbackAfterResume 遇到 drain 超时时中止回滚不碰文件，且自动恢复连接池使数据库仍可查询
	origTimeout := drainConnectionsTimeout
	drainConnectionsTimeout = 80 * time.Millisecond
	defer func() { drainConnectionsTimeout = origTimeout }()

	heldConn, err := st.DB.Conn(context.Background())
	if err != nil {
		t.Fatalf("acquire conn: %v", err)
	}
	var rbTouchedFiles atomic.Bool
	rbErr := st.rollbackAfterResume(func(p string) error {
		rbTouchedFiles.Store(true)
		return errors.New("should not run")
	})
	_ = heldConn.Close()

	if rbErr == nil {
		t.Fatal("expected rollbackAfterResume to return error on drain timeout")
	}
	if rbTouchedFiles.Load() {
		t.Fatal("rollback touched DB/WAL/SHM files while connections were NOT drained!")
	}
	// 不需要手动 resumeConnections，库必须立即可查询
	val, err = st.GetSetting(context.Background(), "marker")
	if err != nil || val != "original" {
		t.Fatalf("database must remain queryable after rollbackAfterResume drain timeout, got (%q, %v)", val, err)
	}
}
