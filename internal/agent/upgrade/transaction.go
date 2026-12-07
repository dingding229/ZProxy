package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// DefaultConfirmWindow 是新版本启动后的观察期：在此期间崩溃重启将自动回滚到 .prev。
const DefaultConfirmWindow = 5 * time.Minute

type Phase string

const (
	PhaseUnconfirmed Phase = "unconfirmed"
	PhaseConfirmed   Phase = "confirmed"
	PhaseRolledBack  Phase = "rolled_back"
)

// State 记录最近一次升级事务的状态，持久化在 <data_dir>/upgrade/state.json。
type State struct {
	TargetVersion string `json:"target_version"`
	PrevVersion   string `json:"prev_version"`
	Phase         Phase  `json:"phase"`
	SwitchedAt    int64  `json:"switched_at"` // Unix 秒
	BinPath       string `json:"bin_path"`
	PrevBinPath   string `json:"prev_bin_path"`
	Message       string `json:"message,omitempty"`
}

func statePath(dataDir string) string {
	return filepath.Join(dataDir, "upgrade", "state.json")
}

// LoadState 读取升级状态文件；若不存在返回 (zero, false, nil)。
func LoadState(dataDir string) (State, bool, error) {
	b, err := os.ReadFile(statePath(dataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, false, nil
		}
		return State{}, false, fmt.Errorf("read upgrade state: %w", err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, false, fmt.Errorf("parse upgrade state: %w", err)
	}
	return st, true, nil
}

func saveState(dataDir string, st State) error {
	dir := filepath.Join(dataDir, "upgrade")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir upgrade dir: %w", err)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal upgrade state: %w", err)
	}
	p := statePath(dataDir)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write upgrade state tmp: %w", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename upgrade state: %w", err)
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
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return err
	}
	if st.Phase != PhaseUnconfirmed {
		return nil
	}
	st.Phase = PhaseConfirmed
	st.Message = "confirmed stable"
	return saveState(dataDir, st)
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
