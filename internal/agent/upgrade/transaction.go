package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	UpgradeID      int64  `json:"upgrade_id,omitempty"` // M19: 主控升级任务 ID
	Generation     string `json:"generation,omitempty"` // R2-08: 本次升级子进程代次标识
	TargetVersion  string `json:"target_version"`
	PrevVersion    string `json:"prev_version"`
	Phase          Phase  `json:"phase"`
	SwitchedAt     int64  `json:"switched_at"`               // Unix 秒
	SwitchedAtNano int64  `json:"switched_at_nano,omitempty"` // R2-08: 亚秒级切换时间戳
	ReadyAtNano    int64  `json:"ready_at_nano,omitempty"`    // R2-08: 本次安装/就绪时间戳，观察期起算点
	ConfirmedAt    int64  `json:"confirmed_at,omitempty"`     // Unix 秒
	BinPath        string `json:"bin_path"`
	PrevBinPath    string `json:"prev_bin_path"`
	TargetSHA256   string `json:"target_sha256,omitempty"` // R2-07/R2-08: 目标二进制 SHA-256
	PrevSHA256     string `json:"prev_sha256,omitempty"`   // R2-07: 升级前二进制 SHA-256
	Mode           string `json:"mode,omitempty"`          // "systemd" | "openrc"
	Message        string `json:"message,omitempty"`
	BootAttempts   int    `json:"boot_attempts,omitempty"` // OpenRC 切换后的启动次数（兼容旧 state.json，默认 0）
	LastBootAt     int64  `json:"last_boot_at,omitempty"`  // OpenRC 最近一次启动时间（Unix 秒）
}

// SwitchedTime 返回本次升级的切换时间（优先亚秒精度）。
func (s State) SwitchedTime() time.Time {
	if s.SwitchedAtNano > 0 {
		return time.Unix(0, s.SwitchedAtNano)
	}
	return time.Unix(s.SwitchedAt, 0)
}

// ReadyTime 返回本次观察期的起算时间：优先 ReadyAtNano，其次 SwitchedAtNano，再次 SwitchedAt。
func (s State) ReadyTime() time.Time {
	if s.ReadyAtNano > 0 {
		return time.Unix(0, s.ReadyAtNano)
	}
	return s.SwitchedTime()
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
		_ = renameFn(p, corruptPath)
		_ = syncDirFn(filepath.Dir(p))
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
	now := time.Now()
	if st.SwitchedAt == 0 {
		st.SwitchedAt = now.Unix()
	}
	if st.SwitchedAtNano == 0 {
		st.SwitchedAtNano = time.Unix(st.SwitchedAt, 0).UnixNano()
	}
	if st.ReadyAtNano == 0 {
		st.ReadyAtNano = st.SwitchedAtNano
	}
	return saveState(dataDir, st)
}

// ConfirmIdentity 描述尝试确认升级的当前运行进程身份（R2-08）。
// 只有匹配目标升级任务的新进程在完整观察期后才被允许确认，旧进程一律不得确认。
type ConfirmIdentity struct {
	IsUpgradeChild bool          // 当前进程是否为平滑切换拉起的子进程（UpgradeChild）
	UpgradeID      int64         // 当前进程继承的升级任务 ID（UpgradeChildID()）
	Generation     string        // 当前进程继承的新进程代次（UpgradeChildGeneration()）
	Version        string        // 当前进程运行版本（buildinfo.Version）
	BinarySHA256   string        // 当前进程运行中二进制的 SHA-256
	ProcessStartAt time.Time     // 当前进程启动时间
	Now            time.Time     // 当前时刻（为零时默认 time.Now()）
	Window         time.Duration // 观察期时长（<=0 时默认 DefaultConfirmWindow）
}

// RunningBinarySHA256 计算当前运行中进程二进制的 SHA-256（用于 R2-08 确认身份绑定）。
func RunningBinarySHA256() (string, error) {
	p := selfExeContentPathFn()
	if p == "" {
		raw, err := readSelfExeFn()
		if err != nil {
			return "", err
		}
		p = stripDeletedSuffix(raw)
	}
	return fileSHA256(p)
}

// EvaluateConfirm 判断当前进程身份是否有权确认 st，以及距离观察期满还需等待多久（R2-08）。
// 返回 eligible=false 表示当前进程不匹配该升级任务（例如旧进程、旧代次、版本/摘要不符），绝不得确认。
func EvaluateConfirm(st State, id ConfirmIdentity) (eligible bool, remaining time.Duration) {
	if st.Phase != PhaseUnconfirmed {
		return false, 0
	}
	// 1. 运行版本必须精确匹配目标版本（去前导 v 后比对）
	if st.TargetVersion != "" {
		if id.Version == "" || normalizeVersionToken(id.Version) != normalizeVersionToken(st.TargetVersion) {
			return false, 0
		}
	}
	// 2. 运行中二进制摘要必须匹配目标摘要
	if st.TargetSHA256 != "" {
		if id.BinarySHA256 == "" || !strings.EqualFold(strings.TrimSpace(id.BinarySHA256), strings.TrimSpace(st.TargetSHA256)) {
			return false, 0
		}
	}
	// 3. 绑定 upgrade_id 与新进程代次（OpenRC 由 supervise-daemon 拉起无继承 env，按启动时间严格排除旧进程）
	if st.Mode == "openrc" {
		if id.Generation != "" && st.Generation != "" && id.Generation != st.Generation {
			return false, 0
		}
		if id.UpgradeID > 0 && st.UpgradeID > 0 && id.UpgradeID != st.UpgradeID {
			return false, 0
		}
		// 旧进程在安装前就已启动，绝不允许在排空期间确认新安装
		if id.ProcessStartAt.IsZero() || id.ProcessStartAt.Before(st.SwitchedTime()) {
			return false, 0
		}
	} else {
		if st.UpgradeID > 0 && id.UpgradeID != st.UpgradeID {
			return false, 0
		}
		if st.Generation != "" && id.Generation != st.Generation {
			return false, 0
		}
		// 若为缺少 generation/upgrade_id 的旧格式 state.json（例如旧版父进程升级到新版），
		// 仅允许平滑切换子进程或在切换后启动的新进程确认，排除旧进程。
		if st.Generation == "" && st.UpgradeID == 0 && !id.IsUpgradeChild {
			if id.ProcessStartAt.IsZero() || id.ProcessStartAt.Before(st.SwitchedTime()) {
				return false, 0
			}
		}
	}

	now := id.Now
	if now.IsZero() {
		now = time.Now()
	}
	win := id.Window
	if win <= 0 {
		win = DefaultConfirmWindow
	}
	anchor := st.ReadyTime()
	elapsed := now.Sub(anchor)
	if elapsed < win {
		return true, win - elapsed
	}
	return true, 0
}

// ConfirmWithIdentity 仅在当前进程完全匹配目标升级任务且观察期（从安装/就绪时间起算）已满时确认升级（R2-08）。
func ConfirmWithIdentity(dataDir string, id ConfirmIdentity) (State, bool, error) {
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return State{}, false, err
	}
	eligible, remaining := EvaluateConfirm(st, id)
	if !eligible || remaining > 0 {
		return st, false, nil
	}
	now := id.Now
	if now.IsZero() {
		now = time.Now()
	}
	st.Phase = PhaseConfirmed
	st.ConfirmedAt = now.Unix()
	st.Message = "confirmed stable"
	if err := saveState(dataDir, st); err != nil {
		return State{}, false, err
	}
	return st, true, nil
}

// Confirm 将未确认的升级标记为已确认（稳定运行满观察期后调用）。
func Confirm(dataDir string) error {
	_, _, err := ConfirmWithState(dataDir)
	return err
}

// ConfirmWithState 将未确认的升级标记为已确认，返回更新后的状态及是否发生了状态推进（unconfirmed -> confirmed）。
// 注：新代码应优先调用 ConfirmWithIdentity 以绑定运行进程身份（R2-08）。
func ConfirmWithState(dataDir string) (State, bool, error) {
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return State{}, false, err
	}
	if st.Phase != PhaseUnconfirmed {
		return st, false, nil
	}
	st.Phase = PhaseConfirmed
	st.ConfirmedAt = time.Now().Unix()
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
	// R2-07：先按摘要恢复可能因掉电/kill -9 中断的安装事务 journal，再检查 state.json。
	if _, err := RecoverInstallJournal(dataDir); err != nil {
		return false, State{}, err
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return false, State{}, err
	}
	if st.Phase != PhaseUnconfirmed {
		return false, st, nil
	}

	if now.Sub(st.ReadyTime()) > window {
		st.Phase = PhaseConfirmed
		st.ConfirmedAt = now.Unix()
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
	// R2-07：先恢复可能未完成的安装事务 journal。
	if _, err := RecoverInstallJournal(dataDir); err != nil {
		return false, State{}, err
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return false, State{}, err
	}
	if st.Phase != PhaseUnconfirmed {
		return false, st, nil
	}

	if now.Sub(st.ReadyTime()) > window {
		st.Phase = PhaseConfirmed
		st.ConfirmedAt = now.Unix()
		st.Message = "confirm window elapsed"
		_ = saveState(dataDir, st)
		return false, st, nil
	}

	if st.BootAttempts <= 0 {
		st.BootAttempts = 1
		st.LastBootAt = now.Unix()
		st.ReadyAtNano = now.UnixNano()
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
