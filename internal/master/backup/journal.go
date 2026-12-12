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
	// RestoreJournalFilename 是位于 dataDir 下的恢复事务日志文件名（M31）。
	RestoreJournalFilename = ".restore-journal.json"

	journalStatePreparing   = "preparing"
	journalStateSwapping    = "swapping"
	journalStateMigrating   = "migrating"
	journalStateCommitted   = "committed"
	journalStateRollingBack = "rolling_back"
)

// RestoreJournal 记录一次数据库替换的持久状态，用于进程异常终止/掉电后的启动恢复（M31）。
type RestoreJournal struct {
	Version        int    `json:"version"`
	State          string `json:"state"`
	DBPath         string `json:"db_path"`
	WorkDir        string `json:"work_dir"`
	CandidateDB    string `json:"candidate_db"`
	RollbackDir    string `json:"rollback_dir"`
	StashedMain    bool   `json:"stashed_main"`
	StashedWal     bool   `json:"stashed_wal"`
	StashedShm     bool   `json:"stashed_shm"`
	MovedCandidate bool   `json:"moved_candidate"`
	UpdatedAt      int64  `json:"updated_at"`
}

func restoreJournalPath(dataDir string) string {
	return filepath.Join(dataDir, RestoreJournalFilename)
}

// writeRestoreJournal 通过临时文件 + fsync + 原子 rename + syncDir 持久化恢复日志。
func writeRestoreJournal(dataDir string, j RestoreJournal) error {
	if j.Version == 0 {
		j.Version = 1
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

// RecoverPendingRestore 在主控打开 SQLite 之前检查并处理未完成的恢复事务（M31）。
// - 若日志为 committed：说明新库已验证并切换成功，仅清理残留工作目录与日志。
// - 若日志为 preparing/swapping/migrating/rolling_back：说明恢复未提交即中断，
//   根据实际文件与日志状态安全回滚至原库（绝不在原库未暂存时删除原库），
//   若无法确认原库完好则报错阻止静默创建空库。
func RecoverPendingRestore(_ context.Context, dataDir, dbPath string, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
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
			_ = os.RemoveAll(j.WorkDir)
		}
		return removeRestoreJournal(dataDir)

	case journalStatePreparing, journalStateSwapping, journalStateMigrating, journalStateRollingBack:
		log.Warn("backup: recovering incomplete restore transaction on startup",
			"state", j.State, "db_path", targetDB, "work_dir", j.WorkDir,
			"stashed_main", j.StashedMain, "moved_candidate", j.MovedCandidate)

		stashMain := filepath.Join(j.RollbackDir, "main.db")
		stashWal := filepath.Join(j.RollbackDir, "main.db-wal")
		stashShm := filepath.Join(j.RollbackDir, "main.db-shm")

		stashMainExists, err := fileExists(stashMain)
		if err != nil {
			return fmt.Errorf("backup: stat stashed main db: %w", err)
		}
		targetExists, err := fileExists(targetDB)
		if err != nil {
			return fmt.Errorf("backup: stat target db: %w", err)
		}

		if stashMainExists {
			// 原库已安全暂存在 rollbackDir 中，先移除可能已移入的候选库，再逐一恢复原库文件。
			if targetExists {
				if err := os.Remove(targetDB); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("backup: remove uncommited candidate target db: %w", err)
				}
			}
			// 清理可能由候选库产生的新 -wal/-shm，再恢复原 -wal/-shm（若有）
			if err := os.Remove(targetDB + "-wal"); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("backup: remove uncommitted target wal: %w", err)
			}
			if err := os.Remove(targetDB + "-shm"); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("backup: remove uncommitted target shm: %w", err)
			}
			if err := os.Rename(stashMain, targetDB); err != nil {
				return fmt.Errorf("backup: restore stashed main db: %w", err)
			}
			if walExists, err := fileExists(stashWal); err != nil {
				return fmt.Errorf("backup: stat stashed wal: %w", err)
			} else if walExists {
				if err := os.Rename(stashWal, targetDB+"-wal"); err != nil {
					return fmt.Errorf("backup: restore stashed wal: %w", err)
				}
			} else if j.StashedWal {
				return fmt.Errorf("backup: stashed wal missing during startup recovery: %s", stashWal)
			}
			if shmExists, err := fileExists(stashShm); err != nil {
				return fmt.Errorf("backup: stat stashed shm: %w", err)
			} else if shmExists {
				if err := os.Rename(stashShm, targetDB+"-shm"); err != nil {
					return fmt.Errorf("backup: restore stashed shm: %w", err)
				}
			} else if j.StashedShm {
				return fmt.Errorf("backup: stashed shm missing during startup recovery: %s", stashShm)
			}
			if err := syncDir(filepath.Dir(targetDB)); err != nil {
				return fmt.Errorf("backup: sync db dir after startup recovery: %w", err)
			}
		} else if targetExists && !j.MovedCandidate {
			// 原库从未被移走（崩溃发生在 stash main 之前），如果 WAL/SHM 被部分移走则恢复它们。
			if walExists, err := fileExists(stashWal); err == nil && walExists {
				if err := os.Rename(stashWal, targetDB+"-wal"); err != nil {
					return fmt.Errorf("backup: restore stashed wal: %w", err)
				}
			}
			if shmExists, err := fileExists(stashShm); err == nil && shmExists {
				if err := os.Rename(stashShm, targetDB+"-shm"); err != nil {
					return fmt.Errorf("backup: restore stashed shm: %w", err)
				}
			}
			if err := syncDir(filepath.Dir(targetDB)); err != nil {
				return fmt.Errorf("backup: sync db dir after startup recovery: %w", err)
			}
		} else {
			// 既找不到暂存原库，也无法确认 targetDB 是原库（防止静默启动空库或未提交半成品库）
			return fmt.Errorf("backup: cannot recover incomplete restore (state=%s, target_exists=%v, stashed_main=%v, work_dir=%s)",
				j.State, targetExists, j.StashedMain, j.WorkDir)
		}

		if j.WorkDir != "" {
			_ = os.RemoveAll(j.WorkDir)
		}
		if err := removeRestoreJournal(dataDir); err != nil {
			return err
		}
		log.Info("backup: successfully rolled back incomplete restore transaction on startup", "db_path", targetDB)
		return nil

	default:
		return fmt.Errorf("backup: unknown restore journal state %q", j.State)
	}
}
