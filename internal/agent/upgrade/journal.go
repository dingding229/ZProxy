package upgrade

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"zproxy/internal/safego"
)

// JournalOp 区分安装事务与回滚事务（N10）。
type JournalOp string

const (
	JournalOpInstall  JournalOp = "install"
	JournalOpRollback JournalOp = "rollback"
)

// JournalStage 描述升级安装/回滚事务 journal 的持久化阶段（R2-07 / N10）。
type JournalStage string

const (
	JournalStagePrepared             JournalStage = "prepared"
	JournalStagePrevBackedUp         JournalStage = "prev_backed_up"
	JournalStageBinaryReplaced       JournalStage = "binary_replaced"
	JournalStageStateWritten         JournalStage = "state_written"
	JournalStageRollbackPrepared     JournalStage = "rollback_prepared"
	JournalStageRollbackRestored     JournalStage = "rollback_restored"
	JournalStageRollbackStateWritten JournalStage = "rollback_state_written"
)

// InstallJournal 持久化一次二进制安装或回滚事务的完整上下文，用于掉电或崩溃后按文件摘要幂等推进（R2-07 / N10）。
type InstallJournal struct {
	Op              JournalOp    `json:"op,omitempty"` // "install"（默认）| "rollback"
	UpgradeID       int64        `json:"upgrade_id,omitempty"`
	TaskUID         string       `json:"task_uid,omitempty"`
	DBInstanceID    string       `json:"db_instance_id,omitempty"`
	Generation      string       `json:"generation,omitempty"`
	TargetVersion   string       `json:"target_version"`
	PrevVersion     string       `json:"prev_version"`
	BinPath         string       `json:"bin_path"`
	PrevBinPath     string       `json:"prev_bin_path"`
	PrevBackupPath  string       `json:"prev_backup_path,omitempty"`
	HadPriorPrev    bool         `json:"had_prior_prev,omitempty"`
	PriorPrevSHA256 string       `json:"prior_prev_sha256,omitempty"`
	NewBinPath      string       `json:"new_bin_path,omitempty"`
	OldSHA256       string       `json:"old_sha256"`
	NewSHA256       string       `json:"new_sha256"`
	Stage           JournalStage `json:"stage"`
	CreatedAt       int64        `json:"created_at"`
	UpdatedAt       int64        `json:"updated_at"`
	ReadyAtNano     int64        `json:"ready_at_nano,omitempty"`
	Mode            string       `json:"mode,omitempty"` // "systemd" | "openrc"
	RollbackReason  string       `json:"rollback_reason,omitempty"`
}

// PostReplaceError 表示正式目标文件已经完成原子 rename 替换，但后续处理（如 chmod 或目录 fsync）失败（R2-07）。
// 调用方必须据此区分「未替换」与「替换后后处理失败」，后者必须按已替换状态执行回滚或保留 journal。
type PostReplaceError struct {
	Op   string
	Path string
	Err  error
}

func (e *PostReplaceError) Error() string {
	return fmt.Sprintf("post-replace %s on %s failed: %v", e.Op, e.Path, e.Err)
}

func (e *PostReplaceError) Unwrap() error {
	return e.Err
}

// IsPostReplaceError 判断错误是否发生在正式文件已完成替换之后的后处理阶段。
func IsPostReplaceError(err error) bool {
	var pe *PostReplaceError
	return errors.As(err, &pe)
}

// JournalRecoveryAction 描述启动恢复 install-journal.json 后采取的动作。
type JournalRecoveryAction string

const (
	JournalRecoveryNone       JournalRecoveryAction = "none"
	JournalRecoveryCompleted  JournalRecoveryAction = "completed"
	JournalRecoveryRolledBack JournalRecoveryAction = "rolled_back"
	JournalRecoveryCleaned    JournalRecoveryAction = "cleaned"
)

// JournalRecoveryResult 描述一次 RecoverInstallJournal 的结果。
type JournalRecoveryResult struct {
	Found   bool
	Action  JournalRecoveryAction
	Journal InstallJournal
	State   State
}

// 以下钩子仅用于单元测试故障注入，生产环境始终为默认 OS 实现。
var (
	renameFn            = os.Rename
	chmodFn             = os.Chmod
	removeFn            = os.Remove
	syncDirFn           = defaultSyncDir
	writeFileAtomicFn   = safego.WriteFileAtomicSync
	journalStageHook    func(stage JournalStage) error
	afterReplaceBinHook func() error
	recoveryStepHook    func(step string) error
)

func journalPath(dataDir string) string {
	return filepath.Join(dataDir, "upgrade", "install-journal.json")
}

func newUpgradeGeneration() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("gen-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

func defaultSyncDir(dir string) error {
	if dir == "" {
		return nil
	}
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) {
		return syncErr
	}
	return closeErr
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) {
		return syncErr
	}
	return closeErr
}

// maybePauseForTest 仅用于 e2e 掉电/kill -9 崩溃点注入（FA-J-07）：
// 严格限制标记文件路径必须位于 <data_dir>/upgrade/ 目录内，绝不向任意系统路径写文件。
func maybePauseForTest(dataDir, envName string) {
	pauseMarker := strings.TrimSpace(os.Getenv(envName))
	if pauseMarker == "" || dataDir == "" {
		return
	}
	upDir := filepath.Clean(filepath.Join(dataDir, "upgrade"))
	cleanMarker := filepath.Clean(pauseMarker)
	if !strings.HasPrefix(cleanMarker, upDir+string(os.PathSeparator)) {
		return
	}
	_ = safego.WriteFileAtomicSync(cleanMarker, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)
	time.Sleep(30 * time.Second)
}

func saveInstallJournal(dataDir string, j InstallJournal) error {
	j.UpdatedAt = time.Now().Unix()
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal install journal: %w", err)
	}
	if err := writeFileAtomicFn(journalPath(dataDir), b, 0o600); err != nil {
		return fmt.Errorf("save install journal: %w", err)
	}
	if journalStageHook != nil {
		if err := journalStageHook(j.Stage); err != nil {
			return err
		}
	}
	return nil
}

// LoadInstallJournal 读取安装事务 journal；若不存在返回 (zero, false, nil)。
// 若文件损坏，隔离重命名并同步父目录。
func LoadInstallJournal(dataDir string) (InstallJournal, bool, error) {
	p := journalPath(dataDir)
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return InstallJournal{}, false, nil
		}
		return InstallJournal{}, false, fmt.Errorf("read install journal: %w", err)
	}
	var j InstallJournal
	if len(b) == 0 || json.Unmarshal(b, &j) != nil || j.BinPath == "" || j.OldSHA256 == "" || (j.Op != JournalOpRollback && j.NewSHA256 == "") {
		return InstallJournal{}, false, &MaintenanceRequiredError{
			Reason: "corrupt_install_journal",
			Detail: fmt.Sprintf("install journal %s is empty, corrupt, or missing required digests", p),
		}
	}
	if j.Op == "" {
		j.Op = JournalOpInstall
	}
	return j, true, nil
}

func removeInstallJournal(dataDir string) error {
	p := journalPath(dataDir)
	if err := removeFn(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove install journal: %w", err)
	}
	if err := syncDirFn(filepath.Dir(p)); err != nil {
		return fmt.Errorf("sync upgrade dir after journal removal: %w", err)
	}
	return nil
}

// atomicReplaceFileEx 将 src 原子替换到 dst（0755），严格区分「未替换」与「替换后后处理失败」，
// 并在每次 rename 后同步父目录（R2-07）。
func atomicReplaceFileEx(src, dst string, removeSrc bool) (replaced bool, err error) {
	dstDir := filepath.Dir(dst)
	srcDir := filepath.Dir(src)
	if removeSrc {
		// 先在 rename 之前确保权限与落盘，降低 rename 后失败概率。
		if err := chmodFn(src, 0o755); err != nil {
			return false, fmt.Errorf("chmod source %s before rename: %w", src, err)
		}
		if err := syncFile(src); err != nil {
			return false, fmt.Errorf("fsync source %s before rename: %w", src, err)
		}
		if err := renameFn(src, dst); err == nil {
			if err := chmodFn(dst, 0o755); err != nil {
				return true, &PostReplaceError{Op: "chmod", Path: dst, Err: err}
			}
			if err := syncDirFn(dstDir); err != nil {
				return true, &PostReplaceError{Op: "sync_dir", Path: dstDir, Err: err}
			}
			if filepath.Clean(srcDir) != filepath.Clean(dstDir) {
				if err := syncDirFn(srcDir); err != nil {
					return true, &PostReplaceError{Op: "sync_src_dir", Path: srcDir, Err: err}
				}
			}
			return true, nil
		}
	}

	tmp := filepath.Join(dstDir, fmt.Sprintf(".%s.tmp.%d", filepath.Base(dst), time.Now().UnixNano()))
	if err := copyFile(src, tmp, 0o755); err != nil {
		return false, err
	}
	if err := renameFn(tmp, dst); err != nil {
		_ = removeFn(tmp)
		return false, err
	}
	if err := chmodFn(dst, 0o755); err != nil {
		return true, &PostReplaceError{Op: "chmod", Path: dst, Err: err}
	}
	if err := syncDirFn(dstDir); err != nil {
		return true, &PostReplaceError{Op: "sync_dir", Path: dstDir, Err: err}
	}
	if removeSrc {
		if rerr := removeFn(src); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return true, &PostReplaceError{Op: "remove_src", Path: src, Err: rerr}
		}
		if filepath.Clean(srcDir) != filepath.Clean(dstDir) {
			if serr := syncDirFn(srcDir); serr != nil {
				return true, &PostReplaceError{Op: "sync_src_dir", Path: srcDir, Err: serr}
			}
		}
	}
	return true, nil
}

// atomicReplaceFile 保留旧签名供内部调用方使用；内部委托给 atomicReplaceFileEx。
func atomicReplaceFile(src, dst string, removeSrc bool) error {
	_, err := atomicReplaceFileEx(src, dst, removeSrc)
	return err
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = removeFn(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = removeFn(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = removeFn(dst)
		return err
	}
	if err := chmodFn(dst, perm); err != nil {
		_ = removeFn(dst)
		return err
	}
	return nil
}

type installTxnRequest struct {
	DataDir       string
	BinPath       string
	NewBinPath    string
	NewSHA256     string // 可选：调用方在启动子进程前预先计算的摘要
	TargetVersion string
	PrevVersion   string
	UpgradeID     int64
	TaskUID       string
	DBInstanceID  string
	Generation    string
	ReadyAt       time.Time
	Mode          string // "systemd" | "openrc"
}

// runInstallTransaction 执行可掉电恢复的二进制安装事务（R2-07）：
// 1. 计算旧/新二进制摘要并备份已有 .prev（如有）；
// 2. 落盘 prepared 阶段 install-journal.json；
// 3. 备份当前 binPath 到 .prev，更新 journal -> prev_backed_up；
// 4. 原子替换 newBinPath -> binPath（区分未替换与后处理失败），更新 journal -> binary_replaced；
// 5. 落盘 unconfirmed state.json（绑定 upgrade_id / generation / sha256 / ready_at），更新 journal -> state_written；
// 6. 清理 .prev.pre-upgrade 与 install-journal.json。
func runInstallTransaction(req installTxnRequest) (State, error) {
	if req.BinPath == "" {
		return State{}, errors.New("upgrade: target binary path is empty")
	}
	if req.Generation == "" {
		req.Generation = newUpgradeGeneration()
	}
	now := time.Now()
	readyAt := req.ReadyAt
	if readyAt.IsZero() {
		readyAt = now
	}
	prevPath := req.BinPath + ".prev"
	prevBackupPath := prevPath + ".pre-upgrade"

	oldSHA, err := fileSHA256(req.BinPath)
	if err != nil {
		return State{}, fmt.Errorf("upgrade: hash current binary %s: %w", req.BinPath, err)
	}
	newSHA := strings.TrimSpace(req.NewSHA256)
	if newSHA == "" {
		newSHA, err = fileSHA256(req.NewBinPath)
		if err != nil {
			return State{}, fmt.Errorf("upgrade: install binary: hash new binary %s: %w", req.NewBinPath, err)
		}
	}

	hadPrev := false
	priorPrevSHA := ""
	if st, serr := os.Lstat(prevPath); serr == nil {
		if st.Mode().IsRegular() {
			h, herr := fileSHA256(prevPath)
			if herr != nil {
				return State{}, fmt.Errorf("upgrade: backup existing prev %s (hash): %w", prevPath, herr)
			}
			if _, bErr := atomicReplaceFileEx(prevPath, prevBackupPath, false); bErr != nil {
				return State{}, fmt.Errorf("upgrade: backup existing prev %s: %w", prevPath, bErr)
			}
			hadPrev = true
			priorPrevSHA = h
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return State{}, fmt.Errorf("upgrade: stat existing prev %s: %w", prevPath, serr)
	}

	restorePrev := func() error {
		if hadPrev {
			if _, rerr := atomicReplaceFileEx(prevBackupPath, prevPath, true); rerr != nil {
				return rerr
			}
			return nil
		}
		if rerr := removeFn(prevPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		return syncDirFn(filepath.Dir(prevPath))
	}
	cleanupPrevBackup := func() {
		if hadPrev {
			_ = removeFn(prevBackupPath)
			_ = syncDirFn(filepath.Dir(prevBackupPath))
		}
	}

	journal := InstallJournal{
		Op:              JournalOpInstall,
		UpgradeID:       req.UpgradeID,
		TaskUID:         req.TaskUID,
		DBInstanceID:    req.DBInstanceID,
		Generation:      req.Generation,
		TargetVersion:   req.TargetVersion,
		PrevVersion:     req.PrevVersion,
		BinPath:         req.BinPath,
		PrevBinPath:     prevPath,
		PrevBackupPath:  prevBackupPath,
		HadPriorPrev:    hadPrev,
		PriorPrevSHA256: priorPrevSHA,
		NewBinPath:      req.NewBinPath,
		OldSHA256:       oldSHA,
		NewSHA256:       newSHA,
		Stage:           JournalStagePrepared,
		CreatedAt:       now.Unix(),
		UpdatedAt:       now.Unix(),
		ReadyAtNano:     readyAt.UnixNano(),
		Mode:            req.Mode,
	}
	if err := saveInstallJournal(req.DataDir, journal); err != nil {
		cleanupPrevBackup()
		return State{}, fmt.Errorf("upgrade: write install journal (prepared): %w", err)
	}

	// Stage 1: 备份正式二进制到 .prev
	if _, err := atomicReplaceFileEx(req.BinPath, prevPath, false); err != nil {
		if restorePrev() == nil {
			_ = removeInstallJournal(req.DataDir)
		}
		return State{}, fmt.Errorf("upgrade: backup current binary to %s: %w", prevPath, err)
	}
	journal.Stage = JournalStagePrevBackedUp
	if err := saveInstallJournal(req.DataDir, journal); err != nil {
		if restorePrev() == nil {
			_ = removeInstallJournal(req.DataDir)
		}
		return State{}, fmt.Errorf("upgrade: write install journal (prev_backed_up): %w", err)
	}

	// Stage 2: 原子替换正式二进制
	replacedBin, replaceErr := atomicReplaceFileEx(req.NewBinPath, req.BinPath, true)
	if replaceErr != nil {
		if !replacedBin {
			// 正式文件未被替换：仅在 .prev 成功还原后才移除 journal（FA-J-06）。
			if restorePrev() == nil {
				_ = removeInstallJournal(req.DataDir)
			}
			return State{}, fmt.Errorf("upgrade: install binary to %s: %w", req.BinPath, replaceErr)
		}
		// 正式文件已被替换，但后处理（如 chmod / syncDir）失败：必须显式回滚正式文件；
		// 若回滚或还原 .prev 失败，保留 journal 供下次启动按摘要恢复（FA-J-06）。
		if _, rbErr := atomicReplaceFileEx(prevPath, req.BinPath, false); rbErr != nil {
			journal.Stage = JournalStageBinaryReplaced
			_ = saveInstallJournal(req.DataDir, journal)
			return State{}, fmt.Errorf("upgrade: install binary post-replace failed (%w) and rollback failed (%v)", replaceErr, rbErr)
		}
		if restorePrev() == nil {
			_ = removeInstallJournal(req.DataDir)
		}
		return State{}, fmt.Errorf("upgrade: install binary to %s (post-replace failed, rolled back): %w", req.BinPath, replaceErr)
	}

	if afterReplaceBinHook != nil {
		if herr := afterReplaceBinHook(); herr != nil {
			if _, rbErr := atomicReplaceFileEx(prevPath, req.BinPath, false); rbErr == nil && restorePrev() == nil {
				_ = removeInstallJournal(req.DataDir)
			}
			return State{}, herr
		}
	}

	journal.Stage = JournalStageBinaryReplaced
	if err := saveInstallJournal(req.DataDir, journal); err != nil {
		if _, rbErr := atomicReplaceFileEx(prevPath, req.BinPath, false); rbErr == nil && restorePrev() == nil {
			_ = removeInstallJournal(req.DataDir)
		}
		return State{}, fmt.Errorf("upgrade: write install journal (binary_replaced): %w", err)
	}

	maybePauseForTest(req.DataDir, "ZPROXY_UPGRADE_TEST_PAUSE_AFTER_REPLACE_FILE")

	// Stage 3: 写入 unconfirmed 状态文件
	switchedAt := time.Now()
	st := State{
		UpgradeID:      req.UpgradeID,
		TaskUID:        req.TaskUID,
		DBInstanceID:   req.DBInstanceID,
		Generation:     req.Generation,
		TargetVersion:  req.TargetVersion,
		PrevVersion:    req.PrevVersion,
		SwitchedAt:     switchedAt.Unix(),
		SwitchedAtNano: switchedAt.UnixNano(),
		ReadyAtNano:    readyAt.UnixNano(),
		BinPath:        req.BinPath,
		PrevBinPath:    prevPath,
		TargetSHA256:   newSHA,
		PrevSHA256:     oldSHA,
		Mode:           req.Mode,
	}
	if err := MarkUnconfirmed(req.DataDir, st); err != nil {
		// 正式文件已被替换但 state.json 写盘失败：从 .prev 恢复正式二进制并还原升级前 .prev；
		// 仅在两者均成功时清理 journal，否则保留 journal 供启动恢复（FA-J-06）。
		if _, rbErr := atomicReplaceFileEx(prevPath, req.BinPath, false); rbErr == nil && restorePrev() == nil {
			_ = removeInstallJournal(req.DataDir)
		}
		return State{}, fmt.Errorf("upgrade: write unconfirmed state: %w", err)
	}

	journal.Stage = JournalStageStateWritten
	_ = saveInstallJournal(req.DataDir, journal)

	// Stage 4: 清理临时备份与 journal
	cleanupPrevBackup()
	_ = removeInstallJournal(req.DataDir)
	st.Phase = PhaseUnconfirmed
	return st, nil
}

func stateMatchesJournal(st State, j InstallJournal) bool {
	if j.Generation != "" && st.Generation == j.Generation {
		return true
	}
	if j.UpgradeID > 0 && st.UpgradeID == j.UpgradeID &&
		(j.NewSHA256 == "" || strings.EqualFold(st.TargetSHA256, j.NewSHA256)) {
		return true
	}
	if j.NewSHA256 != "" && strings.EqualFold(st.TargetSHA256, j.NewSHA256) &&
		normalizeVersionToken(st.TargetVersion) == normalizeVersionToken(j.TargetVersion) {
		return true
	}
	return false
}

// RecoverInstallJournal 在启动或 -check-rollback 阶段检查未完成的 install-journal.json，
// 按正式文件与 .prev 的实际 SHA-256 摘要决定完成事务（补写 unconfirmed state.json）或回滚，
// 全程幂等，任意步骤被再次打断后重试均收敛到同一确定状态（R2-07）。
func RecoverInstallJournal(dataDir string) (JournalRecoveryResult, error) {
	j, ok, err := LoadInstallJournal(dataDir)
	if err != nil || !ok {
		return JournalRecoveryResult{Found: false, Action: JournalRecoveryNone}, err
	}

	step := func(name string) error {
		if recoveryStepHook != nil {
			return recoveryStepHook(name)
		}
		return nil
	}

	// N10：回滚事务 journal 恢复（幂等推进，任意中断重试均收敛到旧版本 + PhaseRolledBack + outbox）。
	if j.Op == JournalOpRollback {
		return recoverRollbackJournal(dataDir, j, step)
	}

	cleanupPrevBackup := func() error {
		if j.PrevBackupPath != "" {
			if err := removeFn(j.PrevBackupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			_ = syncDirFn(filepath.Dir(j.PrevBackupPath))
		}
		return nil
	}

	restorePriorPrev := func() error {
		if j.HadPriorPrev {
			// 若 prevBackupPath 仍在，原子还原到 prevPath；若已还原（二次中断恢复），核对 prevPath 摘要。
			if _, statErr := os.Stat(j.PrevBackupPath); statErr == nil {
				if _, rerr := atomicReplaceFileEx(j.PrevBackupPath, j.PrevBinPath, true); rerr != nil {
					return fmt.Errorf("restore prior prev from %s: %w", j.PrevBackupPath, rerr)
				}
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return statErr
			} else if j.PriorPrevSHA256 != "" {
				if curPrevSHA, herr := fileSHA256(j.PrevBinPath); herr != nil || !strings.EqualFold(curPrevSHA, j.PriorPrevSHA256) {
					return fmt.Errorf("prior prev %s missing or mismatch during recovery", j.PrevBinPath)
				}
			}
			return nil
		}
		// 升级前不存在 .prev：仅当 .prev 仍是本次备份的旧二进制时删除（幂等）。
		if curPrevSHA, herr := fileSHA256(j.PrevBinPath); herr == nil && strings.EqualFold(curPrevSHA, j.OldSHA256) {
			if rerr := removeFn(j.PrevBinPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return rerr
			}
			_ = syncDirFn(filepath.Dir(j.PrevBinPath))
		}
		return nil
	}

	// Case A：正式二进制已经是新版本摘要 -> 完成事务或仅清理残余 journal。
	// FA-J-05：同版本重装（OldSHA256 == NewSHA256）在 prepared/prev_backed_up 阶段尚未替换正式文件，
	// 必须按 stage 走 Case B 中止，避免因 .prev 尚未生成而误入维护模式。
	binSHA, binErr := fileSHA256(j.BinPath)
	prevSHA, prevErr := fileSHA256(j.PrevBinPath)
	sameDigestPreReplace := strings.EqualFold(j.OldSHA256, j.NewSHA256) &&
		(j.Stage == JournalStagePrepared || j.Stage == JournalStagePrevBackedUp)
	if binErr == nil && strings.EqualFold(binSHA, j.NewSHA256) && !sameDigestPreReplace {
		if err := step("case_a_start"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		// FA-J-06：确保权限与目录持久性，不再吞错。
		if err := chmodFn(j.BinPath, 0o755); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover install journal: chmod %s: %w", j.BinPath, err)
		}
		if err := syncDirFn(filepath.Dir(j.BinPath)); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover install journal: sync dir %s: %w", filepath.Dir(j.BinPath), err)
		}

		// 检查 state.json 是否已记录本次升级（可能是 state_written 后被打断，或二次恢复）。
		if curSt, hasSt, stErr := LoadState(dataDir); stErr == nil && hasSt && stateMatchesJournal(curSt, j) {
			if err := step("case_a_before_cleanup"); err != nil {
				return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
			}
			if err := cleanupPrevBackup(); err != nil {
				return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
			}
			if err := step("case_a_before_remove_journal"); err != nil {
				return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
			}
			if err := removeInstallJournal(dataDir); err != nil {
				return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
			}
			return JournalRecoveryResult{
				Found:   true,
				Action:  JournalRecoveryCleaned,
				Journal: j,
				State:   curSt,
			}, nil
		}

		// state.json 尚未写入：要求 .prev 具备完整旧摘要才能安全落盘 unconfirmed 状态。
		if prevErr != nil || !strings.EqualFold(prevSHA, j.OldSHA256) {
			return JournalRecoveryResult{Found: true, Journal: j}, &MaintenanceRequiredError{
				Reason: "install_prev_mismatch",
				Detail: fmt.Sprintf("formal binary is new (%s) but prev %s does not match old sha256",
					j.NewSHA256[:min(12, len(j.NewSHA256))], j.PrevBinPath),
				Err: prevErr,
			}
		}

		switchedSec := j.UpdatedAt
		if switchedSec <= 0 {
			switchedSec = time.Now().Unix()
		}
		readyNano := j.ReadyAtNano
		if readyNano <= 0 {
			readyNano = time.Unix(switchedSec, 0).UnixNano()
		}
		st := State{
			UpgradeID:      j.UpgradeID,
			TaskUID:        j.TaskUID,
			DBInstanceID:   j.DBInstanceID,
			Generation:     j.Generation,
			TargetVersion:  j.TargetVersion,
			PrevVersion:    j.PrevVersion,
			SwitchedAt:     switchedSec,
			SwitchedAtNano: time.Unix(switchedSec, 0).UnixNano(),
			ReadyAtNano:    readyNano,
			BinPath:        j.BinPath,
			PrevBinPath:    j.PrevBinPath,
			TargetSHA256:   j.NewSHA256,
			PrevSHA256:     j.OldSHA256,
			Mode:           j.Mode,
		}
		if err := step("case_a_before_mark_unconfirmed"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := MarkUnconfirmed(dataDir, st); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover install journal: mark unconfirmed: %w", err)
		}
		st.Phase = PhaseUnconfirmed
		if err := step("case_a_after_mark_unconfirmed"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: st}, err
		}
		if err := cleanupPrevBackup(); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: st}, err
		}
		if err := step("case_a_before_remove_journal"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: st}, err
		}
		if err := removeInstallJournal(dataDir); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: st}, err
		}
		return JournalRecoveryResult{
			Found:   true,
			Action:  JournalRecoveryCompleted,
			Journal: j,
			State:   st,
		}, nil
	}

	// Case B：正式二进制仍是旧版本摘要 -> 中止未完成的替换，幂等还原 .prev 并清理 journal。
	if binErr == nil && strings.EqualFold(binSHA, j.OldSHA256) {
		if err := step("case_b_before_restore_prev"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := restorePriorPrev(); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover install journal: %w", err)
		}
		if err := step("case_b_after_restore_prev"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := cleanupPrevBackup(); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := step("case_b_before_remove_journal"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := removeInstallJournal(dataDir); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		return JournalRecoveryResult{
			Found:   true,
			Action:  JournalRecoveryRolledBack,
			Journal: j,
		}, nil
	}

	// Case C：正式二进制缺失或摘要异常，若 .prev 匹配旧摘要则先恢复正式二进制，再还原 .prev 并清理 journal。
	if prevErr == nil && strings.EqualFold(prevSHA, j.OldSHA256) {
		if err := step("case_c_before_restore_bin"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if _, rerr := atomicReplaceFileEx(j.PrevBinPath, j.BinPath, false); rerr != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover install journal: restore bin from prev: %w", rerr)
		}
		if err := step("case_c_after_restore_bin"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := restorePriorPrev(); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover install journal: %w", err)
		}
		if err := cleanupPrevBackup(); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := removeInstallJournal(dataDir); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		return JournalRecoveryResult{
			Found:   true,
			Action:  JournalRecoveryRolledBack,
			Journal: j,
		}, nil
	}

	return JournalRecoveryResult{Found: true, Journal: j}, &MaintenanceRequiredError{
		Reason: "install_digest_mismatch",
		Detail: fmt.Sprintf("neither formal binary %s (%v) nor prev %s (%v) matches expected digests", j.BinPath, binErr, j.PrevBinPath, prevErr),
	}
}

// runRollbackTransaction 以可掉电/二次中断恢复的 journal 事务执行回滚（N10 + N26）：
// 1. 核对 .prev 摘要并落盘 rollback_prepared journal（绝不删除 .prev，避免中途崩溃丢回滚点）；
// 2. 以 copy+rename（removeSrc=false）原子恢复 .prev -> binPath，更新 journal -> rollback_restored；
// 3. 写入持久 outbox（rolled_back）与 state.json（PhaseRolledBack），更新 journal -> rollback_state_written；
// 4. 删除 install-journal.json。
func runRollbackTransaction(dataDir string, st State, targetBin, prevBin, reason string) (State, error) {
	if targetBin == "" || prevBin == "" {
		return st, &MaintenanceRequiredError{
			Reason: "rollback_missing_path",
			Detail: "missing target or prev binary path for rollback",
		}
	}
	prevSHA, err := fileSHA256(prevBin)
	if err != nil {
		return st, &MaintenanceRequiredError{
			Reason: "rollback_prev_unavailable",
			Detail: fmt.Sprintf("prev binary %s unavailable for rollback", prevBin),
			Err:    err,
		}
	}
	if st.PrevSHA256 != "" && !strings.EqualFold(prevSHA, st.PrevSHA256) {
		return st, &MaintenanceRequiredError{
			Reason: "rollback_prev_digest_mismatch",
			Detail: fmt.Sprintf("prev binary %s digest mismatch: got %s want %s", prevBin, prevSHA, st.PrevSHA256),
		}
	}
	curBinSHA, _ := fileSHA256(targetBin)
	if curBinSHA == "" {
		curBinSHA = st.TargetSHA256
	}

	now := time.Now()
	j := InstallJournal{
		Op:             JournalOpRollback,
		UpgradeID:      st.UpgradeID,
		TaskUID:        st.TaskUID,
		DBInstanceID:   st.DBInstanceID,
		Generation:     st.Generation,
		TargetVersion:  st.TargetVersion,
		PrevVersion:    st.PrevVersion,
		BinPath:        targetBin,
		PrevBinPath:    prevBin,
		OldSHA256:      prevSHA,
		NewSHA256:      curBinSHA,
		Stage:          JournalStageRollbackPrepared,
		CreatedAt:      now.Unix(),
		UpdatedAt:      now.Unix(),
		ReadyAtNano:    st.ReadyAtNano,
		Mode:           st.Mode,
		RollbackReason: reason,
	}
	if err := saveInstallJournal(dataDir, j); err != nil {
		return st, fmt.Errorf("rollback: write journal (rollback_prepared): %w", err)
	}

	// 注意：removeSrc=false，保留 .prev 直到回滚彻底提交，防止回滚中途 kill -9 丢失回滚源（N10）。
	if _, err := atomicReplaceFileEx(prevBin, targetBin, false); err != nil {
		return st, fmt.Errorf("rollback: restore %s -> %s: %w", prevBin, targetBin, err)
	}

	j.Stage = JournalStageRollbackRestored
	if err := saveInstallJournal(dataDir, j); err != nil {
		return st, fmt.Errorf("rollback: write journal (rollback_restored): %w", err)
	}

	maybePauseForTest(dataDir, "ZPROXY_UPGRADE_TEST_PAUSE_AFTER_ROLLBACK_REPLACE_FILE")

	if err := finalizeRollbackStateAndOutbox(dataDir, &st, j); err != nil {
		return st, err
	}
	j.Stage = JournalStageRollbackStateWritten
	_ = saveInstallJournal(dataDir, j)
	_ = removeInstallJournal(dataDir)
	return st, nil
}

func finalizeRollbackStateAndOutbox(dataDir string, st *State, j InstallJournal) error {
	outboxMu.Lock()
	defer outboxMu.Unlock()

	reason := j.RollbackReason
	if reason == "" {
		reason = fmt.Sprintf("rolled_back: restored %s from %s", j.PrevVersion, j.TargetVersion)
	}
	// H12 / N26：单次原子写入同时提交 rolled_back 状态与 PendingDelivery，消除 outbox 与 state.json 双写分裂窗口。
	entry := OutboxEntry{
		UpgradeID:    j.UpgradeID,
		TaskUID:      j.TaskUID,
		DBInstanceID: j.DBInstanceID,
		OK:           false,
		Version:      j.TargetVersion,
		Phase:        string(PhaseRolledBack),
		Error:        reason,
		BinarySHA256: j.NewSHA256,
		Generation:   j.Generation,
		CreatedAt:    time.Now().Unix(),
	}
	st.UpgradeID = j.UpgradeID
	st.TaskUID = j.TaskUID
	st.DBInstanceID = j.DBInstanceID
	st.Generation = j.Generation
	st.TargetVersion = j.TargetVersion
	st.PrevVersion = j.PrevVersion
	st.BinPath = j.BinPath
	st.PrevBinPath = j.PrevBinPath
	st.PrevSHA256 = j.OldSHA256
	if j.NewSHA256 != "" {
		st.TargetSHA256 = j.NewSHA256
	}
	st.Mode = j.Mode
	st.Phase = PhaseRolledBack
	st.Message = reason
	st.PendingDelivery = &entry
	st.AckedDeliveryKey = ""
	st.LegacyMigrated = true
	if err := saveState(dataDir, *st); err != nil {
		return fmt.Errorf("rollback: save state: %w", err)
	}
	return nil
}

func recoverRollbackJournal(dataDir string, j InstallJournal, step func(string) error) (JournalRecoveryResult, error) {
	binSHA, binErr := fileSHA256(j.BinPath)
	prevSHA, prevErr := fileSHA256(j.PrevBinPath)

	curSt, hasSt, _ := LoadState(dataDir)
	if !hasSt {
		curSt = State{
			UpgradeID:     j.UpgradeID,
			TaskUID:       j.TaskUID,
			DBInstanceID:  j.DBInstanceID,
			Generation:    j.Generation,
			TargetVersion: j.TargetVersion,
			PrevVersion:   j.PrevVersion,
			BinPath:       j.BinPath,
			PrevBinPath:   j.PrevBinPath,
			TargetSHA256:  j.NewSHA256,
			PrevSHA256:    j.OldSHA256,
			Mode:          j.Mode,
		}
	}

	// 1. 正式路径已恢复为旧摘要 -> 确保权限/目录同步、outbox 与 rolled_back 状态落盘，再清理 journal。
	if binErr == nil && strings.EqualFold(binSHA, j.OldSHA256) {
		if err := step("rollback_case_a_start"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := chmodFn(j.BinPath, 0o755); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover rollback journal: chmod %s: %w", j.BinPath, err)
		}
		if err := syncDirFn(filepath.Dir(j.BinPath)); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover rollback journal: sync dir %s: %w", filepath.Dir(j.BinPath), err)
		}
		if err := step("rollback_case_a_before_finalize"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := finalizeRollbackStateAndOutbox(dataDir, &curSt, j); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := step("rollback_case_a_before_remove_journal"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
		}
		if err := removeInstallJournal(dataDir); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
		}
		return JournalRecoveryResult{
			Found:   true,
			Action:  JournalRecoveryRolledBack,
			Journal: j,
			State:   curSt,
		}, nil
	}

	// 2. 正式路径仍是坏版本或缺失，但 .prev 具备完整旧摘要 -> 继续幂等恢复 .prev -> binPath。
	if prevErr == nil && strings.EqualFold(prevSHA, j.OldSHA256) {
		if err := step("rollback_case_b_before_restore"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if _, err := atomicReplaceFileEx(j.PrevBinPath, j.BinPath, false); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, fmt.Errorf("recover rollback journal: restore bin: %w", err)
		}
		if err := step("rollback_case_b_after_restore"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := finalizeRollbackStateAndOutbox(dataDir, &curSt, j); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j}, err
		}
		if err := step("rollback_case_b_before_remove_journal"); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
		}
		if err := removeInstallJournal(dataDir); err != nil {
			return JournalRecoveryResult{Found: true, Journal: j, State: curSt}, err
		}
		return JournalRecoveryResult{
			Found:   true,
			Action:  JournalRecoveryRolledBack,
			Journal: j,
			State:   curSt,
		}, nil
	}

	return JournalRecoveryResult{Found: true, Journal: j}, &MaintenanceRequiredError{
		Reason: "rollback_digest_mismatch",
		Detail: fmt.Sprintf("neither formal binary %s (%v) nor prev %s (%v) matches rollback target digest", j.BinPath, binErr, j.PrevBinPath, prevErr),
	}
}
