package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"zproxy/internal/safego"
)

// DefaultConfirmWindow 是新版本启动后的观察期：在此期间崩溃重启将自动回滚到 .prev。
const DefaultConfirmWindow = 5 * time.Minute

// DefaultOpenRCCrashThreshold 是 OpenRC 下判定「上次启动后很快崩溃」的存活时长阈值。
// 若距上次启动不足该时长即再次拉起（且仍未确认），判定为崩溃循环并触发回滚；
// 若已稳定运行超过该时长再遇正常 reboot / 手动重启，仅递增计数不误回滚。
const DefaultOpenRCCrashThreshold = 60 * time.Second

type Phase string

const (
	PhaseUnconfirmed Phase = "unconfirmed"
	PhaseConfirmed   Phase = "confirmed"
	PhaseRolledBack  Phase = "rolled_back"
)

// State 记录最近一次升级事务的状态，持久化在 <data_dir>/upgrade/state.json。
type State struct {
	UpgradeID     int64  `json:"upgrade_id,omitempty"` // M19: 主控升级任务 ID
	TargetVersion string `json:"target_version"`
	PrevVersion   string `json:"prev_version"`
	Phase         Phase  `json:"phase"`
	SwitchedAt    int64  `json:"switched_at"` // Unix 秒
	BinPath       string `json:"bin_path"`
	PrevBinPath   string `json:"prev_bin_path"`
	Message       string `json:"message,omitempty"`
	BootAttempts  int    `json:"boot_attempts,omitempty"` // OpenRC 切换后的启动次数（兼容旧 state.json，默认 0）
	LastBootAt    int64  `json:"last_boot_at,omitempty"`  // OpenRC 最近一次启动时间（Unix 秒）
}

func statePath(dataDir string) string {
	return filepath.Join(dataDir, "upgrade", "state.json")
}

// LoadState 读取升级状态文件；若不存在返回 (zero, false, nil)。
// 若文件为空或 JSON 损坏，自动重命名为 state.json.corrupt.<unix> 防止后续启动死循环。
func LoadState(dataDir string) (State, bool, error) {
	p := statePath(dataDir)
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, false, nil
		}
		return State{}, false, fmt.Errorf("read upgrade state: %w", err)
	}
	var st State
	if len(b) == 0 || json.Unmarshal(b, &st) != nil {
		corruptPath := fmt.Sprintf("%s.corrupt.%d", p, time.Now().Unix())
		_ = os.Rename(p, corruptPath)
		return State{}, false, fmt.Errorf("parse upgrade state (quarantined to %s)", corruptPath)
	}
	return st, true, nil
}

func saveState(dataDir string, st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal upgrade state: %w", err)
	}
	if err := safego.WriteFileAtomicSync(statePath(dataDir), b, 0o600); err != nil {
		return fmt.Errorf("save upgrade state: %w", err)
	}
	return nil
}

// MarkUnconfirmed 写入未确认的升级状态。
func MarkUnconfirmed(dataDir string, st State) error {
	st.Phase = PhaseUnconfirmed
	if st.SwitchedAt == 0 {
		st.SwitchedAt = time.Now().Unix()
	}
	return saveState(dataDir, st)
}

// Confirm 将未确认的升级标记为已确认（稳定运行满观察期后调用）。
func Confirm(dataDir string) error {
	_, _, err := ConfirmWithState(dataDir)
	return err
}

// ConfirmWithState 将未确认的升级标记为已确认，返回更新后的状态及是否发生了状态推进（unconfirmed -> confirmed）。
func ConfirmWithState(dataDir string) (State, bool, error) {
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return State{}, false, err
	}
	if st.Phase != PhaseUnconfirmed {
		return st, false, nil
	}
	st.Phase = PhaseConfirmed
	st.Message = "confirmed stable"
	if err := saveState(dataDir, st); err != nil {
		return State{}, false, err
	}
	return st, true, nil
}

// CheckRollback 在 systemd ExecStartPre（zproxy-agent -check-rollback）时执行：
// 若存在未确认升级且距离切换时间在 window 内，将 .prev 原子换回目标二进制并记录 rolled_back；
// 若已超过 window，则标记为 confirmed。
func CheckRollback(dataDir, fallbackBinPath string, now time.Time, window time.Duration) (bool, State, error) {
	if window <= 0 {
		window = DefaultConfirmWindow
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return false, State{}, err
	}
	if st.Phase != PhaseUnconfirmed {
		return false, st, nil
	}

	switched := time.Unix(st.SwitchedAt, 0)
	if now.Sub(switched) > window {
		st.Phase = PhaseConfirmed
		st.Message = "confirm window elapsed"
		_ = saveState(dataDir, st)
		return false, st, nil
	}

	targetBin := st.BinPath
	if targetBin == "" {
		targetBin = fallbackBinPath
	}
	prevBin := st.PrevBinPath
	if prevBin == "" && targetBin != "" {
		prevBin = targetBin + ".prev"
	}
	if targetBin == "" || prevBin == "" {
		return false, st, errors.New("rollback: missing bin path")
	}
	if _, err := os.Stat(prevBin); err != nil {
		return false, st, fmt.Errorf("rollback: prev binary %s unavailable: %w", prevBin, err)
	}

	if err := atomicReplaceFile(prevBin, targetBin, true); err != nil {
		return false, st, fmt.Errorf("rollback: restore %s -> %s: %w", prevBin, targetBin, err)
	}

	st.Phase = PhaseRolledBack
	st.Message = fmt.Sprintf("rolled_back: crashed within %s after upgrading to %s, restored %s",
		window, st.TargetVersion, st.PrevVersion)
	if err := saveState(dataDir, st); err != nil {
		return true, st, err
	}
	return true, st, nil
}

// CheckOpenRCStartupRollback 在 ZPROXY_OPENRC=1 环境下于进程启动早期执行：
//   - 若状态非 unconfirmed，直接返回 false；
//   - 若已超过 window，标记 confirmed 并返回 false；
//   - 若为切换后首次启动（BootAttempts == 0），仅记录 BootAttempts=1 与 LastBootAt，不回滚；
//   - 若 BootAttempts >= 1（未确认即再次启动）：
//     * 若距上次启动存活不足 crashThreshold（或连续未确认启动 >= 3 次），判定为崩溃循环，
//       原子恢复 .prev 并标记 rolled_back，返回 true（调用方以非 0 退出，由 supervise-daemon 拉起旧版）；
//     * 若上次已稳定存活超过 crashThreshold（例如正常 reboot 或管理员手动重启一次），
//       仅递增 BootAttempts 并刷新 LastBootAt，继续运行不误回滚。
func CheckOpenRCStartupRollback(dataDir, fallbackBinPath string, now time.Time, window, crashThreshold time.Duration) (bool, State, error) {
	if window <= 0 {
		window = DefaultConfirmWindow
	}
	if crashThreshold <= 0 {
		crashThreshold = DefaultOpenRCCrashThreshold
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return false, State{}, err
	}
	if st.Phase != PhaseUnconfirmed {
		return false, st, nil
	}

	switched := time.Unix(st.SwitchedAt, 0)
	if now.Sub(switched) > window {
		st.Phase = PhaseConfirmed
		st.Message = "confirm window elapsed"
		_ = saveState(dataDir, st)
		return false, st, nil
	}

	if st.BootAttempts <= 0 {
		st.BootAttempts = 1
		st.LastBootAt = now.Unix()
		if err := saveState(dataDir, st); err != nil {
			return false, st, err
		}
		return false, st, nil
	}

	lived := now.Sub(time.Unix(st.LastBootAt, 0))
	isQuickCrash := st.LastBootAt > 0 && lived < crashThreshold
	if !isQuickCrash && st.BootAttempts < 2 {
		st.BootAttempts++
		st.LastBootAt = now.Unix()
		if err := saveState(dataDir, st); err != nil {
			return false, st, err
		}
		return false, st, nil
	}

	targetBin := st.BinPath
	if targetBin == "" {
		targetBin = fallbackBinPath
	}
	prevBin := st.PrevBinPath
	if prevBin == "" && targetBin != "" {
		prevBin = targetBin + ".prev"
	}
	if targetBin == "" || prevBin == "" {
		return false, st, errors.New("rollback: missing bin path")
	}
	if _, err := os.Stat(prevBin); err != nil {
		return false, st, fmt.Errorf("rollback: prev binary %s unavailable: %w", prevBin, err)
	}
	if err := atomicReplaceFile(prevBin, targetBin, true); err != nil {
		return false, st, fmt.Errorf("rollback: restore %s -> %s: %w", prevBin, targetBin, err)
	}

	st.Phase = PhaseRolledBack
	st.Message = fmt.Sprintf("rolled_back(openrc): crashed after %s (boot #%d) upgrading to %s, restored %s",
		lived.Truncate(time.Second), st.BootAttempts, st.TargetVersion, st.PrevVersion)
	if err := saveState(dataDir, st); err != nil {
		return true, st, err
	}
	return true, st, nil
}

// ConsumeRolledBack 检查是否存在待上报的回滚记录；若有，消费并清除标志，避免重复上报。
func ConsumeRolledBack(dataDir string) (State, bool) {
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok || st.Phase != PhaseRolledBack {
		return State{}, false
	}
	stCopy := st
	st.Phase = PhaseConfirmed
	_ = saveState(dataDir, st)
	return stCopy, true
}

// atomicReplaceFile 将 src 原子替换到 dst（0755）。
// 若 removeSrc 为 true，优先同分区 os.Rename；跨分区时先拷贝到 dst 同目录临时文件再 Rename。
func atomicReplaceFile(src, dst string, removeSrc bool) error {
	if removeSrc {
		if err := os.Rename(src, dst); err == nil {
			return os.Chmod(dst, 0o755)
		}
	}
	dir := filepath.Dir(dst)
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%d", filepath.Base(dst), time.Now().UnixNano()))
	if err := copyFile(src, tmp, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if removeSrc {
		_ = os.Remove(src)
	}
	return nil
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
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Chmod(dst, perm)
}
