package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

const (
	// RestoreJournalFilename 是位于 dataDir 下的恢复事务日志文件名（M31/R2-05）。
	RestoreJournalFilename = ".restore-journal.json"

	journalStatePreparing   = "preparing"
	journalStateSwapping    = "swapping"
	journalStateMigrating   = "migrating"
	journalStateCommitted   = "committed"
	journalStateRollingBack = "rolling_back"
)

// RestoreJournal 记录一次数据库替换的持久状态，用于进程异常终止/掉电后的启动恢复（M31/R2-05）。
// 每个文件（main/wal/shm）与阶段（暂存/安装候选/清理候选/还原）独立记录，确保任意阶段中断（含连续中断多次）均可幂等重做。
type RestoreJournal struct {
	Version             int    `json:"version"`
	State               string `json:"state"`
	DBPath              string `json:"db_path"`
	WorkDir             string `json:"work_dir"`
	CandidateDB         string `json:"candidate_db"`
	RollbackDir         string `json:"rollback_dir"`
	StashedMain         bool   `json:"stashed_main"`
	StashedWal          bool   `json:"stashed_wal"`
	StashedShm          bool   `json:"stashed_shm"`
	CandidateInstalling bool   `json:"candidate_installing,omitempty"`
	MovedCandidate      bool   `json:"moved_candidate"`
	CandidateCleaned    bool   `json:"candidate_cleaned,omitempty"`
	RestoredMain        bool   `json:"restored_main,omitempty"`
	RestoredWal         bool   `json:"restored_wal,omitempty"`
	RestoredShm         bool   `json:"restored_shm,omitempty"`
	UpdatedAt           int64  `json:"updated_at"`
}

func restoreJournalPath(dataDir string) string {
	return filepath.Join(dataDir, RestoreJournalFilename)
}

// writeRestoreJournal 通过临时文件 + fsync + 原子 rename + syncDir 持久化恢复日志。
func writeRestoreJournal(dataDir string, j RestoreJournal) error {
	if j.Version == 0 {
		j.Version = 2
	}
	j.UpdatedAt = time.Now().Unix()
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("backup: marshal restore journal: %w", err)
	}
	tmpPath := filepath.Join(dataDir, ".restore-journal.tmp")
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("backup: open temp restore journal: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("backup: write temp restore journal: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("backup: sync temp restore journal: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("backup: close temp restore journal: %w", err)
	}
	if err := os.Rename(tmpPath, restoreJournalPath(dataDir)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("backup: rename restore journal: %w", err)
	}
	if err := syncDir(dataDir); err != nil {
		return fmt.Errorf("backup: sync dir for restore journal: %w", err)
	}
	return nil
}

func readRestoreJournal(dataDir string) (*RestoreJournal, error) {
	p := restoreJournalPath(dataDir)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("backup: read restore journal: %w", err)
	}
	var j RestoreJournal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("backup: corrupt restore journal %s: %w", p, err)
	}
	if j.DBPath == "" || j.RollbackDir == "" {
		return nil, fmt.Errorf("backup: incomplete restore journal %s", p)
	}
	return &j, nil
}

func removeRestoreJournal(dataDir string) error {
	p := restoreJournalPath(dataDir)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("backup: remove restore journal: %w", err)
	}
	return syncDir(dataDir)
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func defaultRestoreFSOps() restoreFSOps {
	return restoreFSOps{
		rename:        os.Rename,
		remove:        os.Remove,
		removeAll:     os.RemoveAll,
		chmod:         os.Chmod,
		syncDir:       syncDir,
		writeJournal:  writeRestoreJournal,
		removeJournal: removeRestoreJournal,
	}
}

// RecoverPendingRestore 在主控或应急 CLI 打开 SQLite 之前检查并处理未完成的恢复事务（M31/R2-05）。
// 1. 首先非阻塞获取跨进程恢复锁（flock）；若存在活跃恢复，直接返回 ErrRestoreInProgress 拒绝打开库。
// 2. 若日志为 committed：说明新库已持久化提交，仅清理残留工作目录与日志。
// 3. 若日志为 preparing/swapping/migrating/rolling_back：按每文件所有权与已完成阶段幂等回滚至原库
//    （原 WAL/SHM 未暂存时绝不删除目标 WAL/SHM；回滚中途再次中断也可重复执行直至完成）。
func RecoverPendingRestore(ctx context.Context, dataDir, dbPath string, log *slog.Logger) error {
	return recoverPendingRestoreWithOps(ctx, dataDir, dbPath, log, defaultRestoreFSOps())
}

// RecoverPendingRestoreAndHoldShared 在完成未决恢复事务检查/回滚后，将排他恢复锁原子降级为共享操作锁并返回（N08），
// 实现启动恢复/CLI 恢复与后续打开 SQLite 之间的无缝交接；调用方必须在关闭数据库后调用 lock.Release()。
func RecoverPendingRestoreAndHoldShared(ctx context.Context, dataDir, dbPath string, log *slog.Logger) (*RestoreLock, error) {
	if log == nil {
		log = slog.Default()
	}
	lock, err := TryAcquireRestoreLock(dataDir)
	if err != nil {
		return nil, err
	}
	if err := recoverPendingRestoreLocked(ctx, dataDir, dbPath, log, defaultRestoreFSOps()); err != nil {
		lock.Release()
		return nil, err
	}
	if err := lock.DowngradeToShared(); err != nil {
		lock.Release()
		return nil, err
	}
	return lock, nil
}

func recoverPendingRestoreWithOps(ctx context.Context, dataDir, dbPath string, log *slog.Logger, ops restoreFSOps) error {
	if log == nil {
		log = slog.Default()
	}
	lock, err := TryAcquireRestoreLock(dataDir)
	if err != nil {
		return err
	}
	defer lock.Release()
	return recoverPendingRestoreLocked(ctx, dataDir, dbPath, log, ops)
}

func recoverPendingRestoreLocked(_ context.Context, dataDir, dbPath string, log *slog.Logger, ops restoreFSOps) error {

	j, err := readRestoreJournal(dataDir)
	if err != nil {
		return err
	}
	if j == nil {
		return nil
	}

	targetDB := dbPath
	if targetDB == "" {
		targetDB = j.DBPath
	}

	switch j.State {
	case journalStateCommitted:
		log.Warn("backup: cleaning up committed restore journal after crash", "work_dir", j.WorkDir)
		if j.WorkDir != "" {
			if err := ops.removeAll(j.WorkDir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("backup: remove committed restore workdir: %w", err)
			}
		}
		return ops.removeJournal(dataDir)

	case journalStatePreparing, journalStateSwapping, journalStateMigrating, journalStateRollingBack:
		log.Warn("backup: recovering incomplete restore transaction on startup",
			"state", j.State, "db_path", targetDB, "work_dir", j.WorkDir,
			"stashed_main", j.StashedMain, "stashed_wal", j.StashedWal, "stashed_shm", j.StashedShm,
			"candidate_installing", j.CandidateInstalling, "moved_candidate", j.MovedCandidate,
			"candidate_cleaned", j.CandidateCleaned, "restored_main", j.RestoredMain,
			"restored_wal", j.RestoredWal, "restored_shm", j.RestoredShm)

		if err := rollbackRestoreJournal(dataDir, targetDB, j, ops, true); err != nil {
			return err
		}
		log.Info("backup: successfully rolled back incomplete restore transaction on startup", "db_path", targetDB)
		return nil

	default:
		return fmt.Errorf("backup: unknown restore journal state %q", j.State)
	}
}

// rollbackRestoreJournal 按每文件所有权与已完成阶段幂等执行回滚（供同步回滚与启动重做共用，R2-05）。
// removeWorkDir 为 true 时（启动恢复）在全部文件还原后清理 WorkDir；同步回滚由调用方 defer 控制。
func rollbackRestoreJournal(dataDir, targetDB string, j *RestoreJournal, ops restoreFSOps, removeWorkDir bool) error {
	if j.State != journalStateRollingBack {
		j.State = journalStateRollingBack
		if err := ops.writeJournal(dataDir, *j); err != nil {
			return fmt.Errorf("backup: write rolling_back journal: %w", err)
		}
	}

	stashMain := filepath.Join(j.RollbackDir, "main.db")
	stashWal := filepath.Join(j.RollbackDir, "main.db-wal")
	stashShm := filepath.Join(j.RollbackDir, "main.db-shm")
	targetDir := filepath.Dir(targetDB)

	candidateMayExist := j.CandidateInstalling || j.MovedCandidate

	// Step R1：仅当候选库可能已移入目标路径且尚未清理、尚未还原主库时，才清理目标路径上的候选文件。
	// 当 !candidateMayExist 时，原主库/WAL/SHM 可能仍留在 targetDB*，严禁删除任何目标文件！
	if candidateMayExist && !j.CandidateCleaned && !j.RestoredMain {
		if j.StashedMain {
			stashMainExists, err := fileExists(stashMain)
			if err != nil {
				return fmt.Errorf("backup: stat stashed main db before cleaning candidate: %w", err)
			}
			if !stashMainExists {
				return fmt.Errorf("backup: stashed main db missing before cleaning candidate: %s", stashMain)
			}
		}
		if err := removeIfExistsWith(ops.remove, targetDB); err != nil {
			return fmt.Errorf("backup: remove uncommitted candidate target db: %w", err)
		}
		if err := removeIfExistsWith(ops.remove, targetDB+"-wal"); err != nil {
			return fmt.Errorf("backup: remove uncommitted candidate target wal: %w", err)
		}
		if err := removeIfExistsWith(ops.remove, targetDB+"-shm"); err != nil {
			return fmt.Errorf("backup: remove uncommitted candidate target shm: %w", err)
		}
		if err := ops.syncDir(targetDir); err != nil {
			return fmt.Errorf("backup: sync db dir after candidate cleanup: %w", err)
		}
		j.CandidateCleaned = true
		if err := ops.writeJournal(dataDir, *j); err != nil {
			return fmt.Errorf("backup: persist candidate_cleaned journal: %w", err)
		}
	}

	// Step R2：幂等还原主库文件。
	if !j.RestoredMain {
		stashMainExists, err := fileExists(stashMain)
		if err != nil {
			return fmt.Errorf("backup: stat stashed main db: %w", err)
		}
		targetExists, err := fileExists(targetDB)
		if err != nil {
			return fmt.Errorf("backup: stat target db: %w", err)
		}

		switch {
		case stashMainExists:
			if targetExists {
				return fmt.Errorf("backup: unexpected target db %s exists while stashed main db %s is still present", targetDB, stashMain)
			}
			if err := ops.rename(stashMain, targetDB); err != nil {
				return fmt.Errorf("backup: restore stashed main db: %w", err)
			}
			if err := syncDirsForRename(ops.syncDir, stashMain, targetDB); err != nil {
				return fmt.Errorf("backup: sync dirs after restoring main db: %w", err)
			}
		case targetExists && (j.CandidateCleaned || !candidateMayExist):
			// 原库从未被暂存，或在上一次被中断的回滚中已还原完成。
		default:
			return fmt.Errorf("backup: cannot recover incomplete restore (state=%s, target_exists=%v, stashed_main=%v, candidate_cleaned=%v, work_dir=%s)",
				j.State, targetExists, j.StashedMain, j.CandidateCleaned, j.WorkDir)
		}

		j.RestoredMain = true
		if err := ops.writeJournal(dataDir, *j); err != nil {
			return fmt.Errorf("backup: persist restored_main journal: %w", err)
		}
	}

	// Step R3：幂等还原 WAL 文件（绝不删除未暂存的原 WAL）。
	if !j.RestoredWal {
		stashWalExists, err := fileExists(stashWal)
		if err != nil {
			return fmt.Errorf("backup: stat stashed wal: %w", err)
		}
		if stashWalExists {
			if err := ops.rename(stashWal, targetDB+"-wal"); err != nil {
				return fmt.Errorf("backup: restore stashed wal: %w", err)
			}
			if err := syncDirsForRename(ops.syncDir, stashWal, targetDB+"-wal"); err != nil {
				return fmt.Errorf("backup: sync dirs after restoring wal: %w", err)
			}
		} else if j.StashedWal {
			// 若上次中断发生在 rename(stashWal, targetDB+"-wal") 之后、写 restored_wal 之前，
			// 此时 targetDB+"-wal" 必然存在（因 R1 已清理候选 WAL）。
			targetWalExists, err := fileExists(targetDB + "-wal")
			if err != nil {
				return fmt.Errorf("backup: stat target wal: %w", err)
			}
			if !targetWalExists {
				return fmt.Errorf("backup: stashed wal missing during recovery: %s", stashWal)
			}
		}
		j.RestoredWal = true
		if err := ops.writeJournal(dataDir, *j); err != nil {
			return fmt.Errorf("backup: persist restored_wal journal: %w", err)
		}
	}

	// Step R4：幂等还原 SHM 文件（绝不删除未暂存的原 SHM）。
	if !j.RestoredShm {
		stashShmExists, err := fileExists(stashShm)
		if err != nil {
			return fmt.Errorf("backup: stat stashed shm: %w", err)
		}
		if stashShmExists {
			if err := ops.rename(stashShm, targetDB+"-shm"); err != nil {
				return fmt.Errorf("backup: restore stashed shm: %w", err)
			}
			if err := syncDirsForRename(ops.syncDir, stashShm, targetDB+"-shm"); err != nil {
				return fmt.Errorf("backup: sync dirs after restoring shm: %w", err)
			}
		} else if j.StashedShm {
			targetShmExists, err := fileExists(targetDB + "-shm")
			if err != nil {
				return fmt.Errorf("backup: stat target shm: %w", err)
			}
			if !targetShmExists {
				return fmt.Errorf("backup: stashed shm missing during recovery: %s", stashShm)
			}
		}
		j.RestoredShm = true
		if err := ops.writeJournal(dataDir, *j); err != nil {
			return fmt.Errorf("backup: persist restored_shm journal: %w", err)
		}
	}

	// Step R5：同步目录、清理工作目录（启动恢复）并移除 journal。
	if err := ops.syncDir(targetDir); err != nil {
		return fmt.Errorf("backup: sync db dir after rollback: %w", err)
	}
	if removeWorkDir && j.WorkDir != "" {
		if err := ops.removeAll(j.WorkDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("backup: remove rollback workdir: %w", err)
		}
	}
	if err := ops.removeJournal(dataDir); err != nil {
		return fmt.Errorf("backup: remove journal after rollback: %w", err)
	}
	return nil
}
