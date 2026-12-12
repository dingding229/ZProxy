//go:build !unix

package backup

import "errors"

// ErrRestoreInProgress 表示另一进程正在执行数据库恢复。
var ErrRestoreInProgress = errors.New("backup: active restore or exclusive database operation in progress")

type RestoreLock struct{}

func TryAcquireRestoreLock(string) (*RestoreLock, error) {
	return &RestoreLock{}, nil
}

func TryAcquireSharedOpLock(string) (*RestoreLock, error) {
	return &RestoreLock{}, nil
}

func (l *RestoreLock) DowngradeToShared() error { return nil }

func (l *RestoreLock) Release() {}
