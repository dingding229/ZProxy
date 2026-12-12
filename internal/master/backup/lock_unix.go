//go:build unix

package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const restoreLockFilename = ".restore.lock"

// ErrRestoreInProgress 表示另一进程（或当前进程）正在执行数据库恢复或持有冲突操作锁（R2-05/N08）。
var ErrRestoreInProgress = errors.New("backup: active restore or exclusive database operation in progress")

// RestoreLock 持有跨进程文件锁（flock），用于互斥在线恢复（排他锁 LOCK_EX）与 CLI/启动恢复（共享锁 LOCK_SH）。
type RestoreLock struct {
	file *os.File
}

func acquireLockMode(dataDir string, how int) (*RestoreLock, error) {
	if dataDir == "" {
		return nil, errors.New("backup: empty dataDir for restore lock")
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("backup: mkdir for restore lock: %w", err)
	}
	lockPath := filepath.Join(dataDir, restoreLockFilename)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("backup: open restore lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrRestoreInProgress
		}
		return nil, fmt.Errorf("backup: flock %s: %w", lockPath, err)
	}
	return &RestoreLock{file: f}, nil
}

// TryAcquireRestoreLock 非阻塞获取数据目录下的跨进程排他恢复锁（LOCK_EX|LOCK_NB）。
// 若已有活跃恢复或 CLI 共享操作锁持有该锁，立即返回 ErrRestoreInProgress。
func TryAcquireRestoreLock(dataDir string) (*RestoreLock, error) {
	return acquireLockMode(dataDir, syscall.LOCK_EX|syscall.LOCK_NB)
}

// TryAcquireSharedOpLock 非阻塞获取数据目录下的跨进程共享操作锁（LOCK_SH|LOCK_NB，N08）。
// 应急 CLI 从打开数据库前到关闭数据库后全程持有，防止与在线恢复并发换库；若活跃恢复持有排他锁则返回 ErrRestoreInProgress。
func TryAcquireSharedOpLock(dataDir string) (*RestoreLock, error) {
	return acquireLockMode(dataDir, syscall.LOCK_SH|syscall.LOCK_NB)
}

// DowngradeToShared 将当前持有的排他锁（LOCK_EX）原子降级为共享锁（LOCK_SH），
// 用于启动恢复/CLI 恢复与后续打开 SQLite 之间的无缝交接（N08）。
func (l *RestoreLock) DowngradeToShared() error {
	if l == nil || l.file == nil {
		return nil
	}
	if err := syscall.Flock(int(l.file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return ErrRestoreInProgress
		}
		return fmt.Errorf("backup: downgrade restore lock to shared: %w", err)
	}
	return nil
}

// Release 释放跨进程恢复锁（不删除锁文件本身，避免 inode 竞态）。
func (l *RestoreLock) Release() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}
