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

// ErrRestoreInProgress 表示另一进程（或当前进程）正在执行数据库恢复，拒绝并发打开/恢复数据库（R2-05）。
var ErrRestoreInProgress = errors.New("backup: active restore operation in progress")

// RestoreLock 持有跨进程排他文件锁（flock），用于互斥在线恢复、启动恢复与应急 CLI。
type RestoreLock struct {
	file *os.File
}

// TryAcquireRestoreLock 非阻塞获取数据目录下的跨进程恢复锁。
// 若已有活跃恢复持有该锁，立即返回 ErrRestoreInProgress。
func TryAcquireRestoreLock(dataDir string) (*RestoreLock, error) {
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
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrRestoreInProgress
		}
		return nil, fmt.Errorf("backup: flock %s: %w", lockPath, err)
	}
	return &RestoreLock{file: f}, nil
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
