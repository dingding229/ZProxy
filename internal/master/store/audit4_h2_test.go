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
// 1. 并发写入下 ReplaceDB 期间连接池暂停，迁移在独立连接完成，不会打到半成品；
// 2. 迁移阶段 ctx 取消时，在连接池保持暂停状态下安全回滚；
// 3. rollbackAfterResume 遇到 drain 超时时中止回滚，绝不调用 rollback 动 WAL/SHM。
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

	// 准备一份合法备份文件
	bakPath := filepath.Join(dir, "backup.db")
	if err := st.VacuumInto(ctx, bakPath); err != nil {
		t.Fatalf("backup: %v", err)
	}
	// 更新主库 marker，便于验证恢复与回滚结果
	if err := st.SetSetting(ctx, "marker", "current"); err != nil {
		t.Fatalf("update marker: %v", err)
	}

	// 场景 1：并发写入下执行 ReplaceDB，ctx 取消 -> 安全回滚到 current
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
	err = st.ReplaceDB(cancelCtx, func(p string) error {
		if err := copyFile(p, savedOrig); err != nil {
			return err
		}
		if err := copyFile(bakPath, p); err != nil {
			return err
		}
		// 模拟 swap 后、migrate 期间 ctx 取消
		cancel()
		return nil
	}, func(p string) error {
		rollbackCalled.Store(true)
		return copyFile(savedOrig, p)
	})
	close(stopWriters)
	writerWG.Wait()

	if err == nil {
		t.Fatal("expected ReplaceDB to fail on canceled ctx")
	}
	if !rollbackCalled.Load() {
		t.Fatal("expected rollback to be invoked when migrate failed on canceled ctx")
	}
	val, err := st.GetSetting(context.Background(), "marker")
	if err != nil || val != "current" {
		t.Fatalf("after rollback marker = (%q, %v), want (current, nil)", val, err)
	}

	// 场景 2：rollbackAfterResume 在存在未释放连接导致 drain 超时时，必须中止回滚且绝不调用 rollback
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
	st.resumeConnections()

	if rbErr == nil {
		t.Fatal("expected rollbackAfterResume to return error on drain timeout")
	}
	if rbTouchedFiles.Load() {
		t.Fatal("rollback touched DB/WAL/SHM files while connections were NOT drained!")
	}
}
