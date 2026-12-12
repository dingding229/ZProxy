package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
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
	UpgradeID        int64        `json:"upgrade_id,omitempty"`         // M19: 主控升级任务 ID
	TaskUID          string       `json:"task_uid,omitempty"`           // H11: 不可重用升级任务标识
	DBInstanceID     string       `json:"db_instance_id,omitempty"`     // H11: 签发主控数据库实例标识
	Generation       string       `json:"generation,omitempty"`         // R2-08: 本次升级子进程代次标识
	TargetVersion    string       `json:"target_version"`
	PrevVersion      string       `json:"prev_version"`
	Phase            Phase        `json:"phase"`
	SwitchedAt       int64        `json:"switched_at"`                  // Unix 秒
	SwitchedAtNano   int64        `json:"switched_at_nano,omitempty"`   // R2-08: 亚秒级切换时间戳
	ReadyAtNano      int64        `json:"ready_at_nano,omitempty"`      // R2-08: 本次安装/就绪时间戳，观察期起算点
	ConfirmedAt      int64        `json:"confirmed_at,omitempty"`       // Unix 秒
	BinPath          string       `json:"bin_path"`
	PrevBinPath      string       `json:"prev_bin_path"`
	TargetSHA256     string       `json:"target_sha256,omitempty"`      // R2-07/R2-08: 目标二进制 SHA-256
	PrevSHA256       string       `json:"prev_sha256,omitempty"`        // R2-07: 升级前二进制 SHA-256
	Mode             string       `json:"mode,omitempty"`               // "systemd" | "openrc"
	BootObserved     bool         `json:"boot_observed,omitempty"`      // N09: 断电/重启超过观察期后继续由新启动进程完整观察
	Message          string       `json:"message,omitempty"`
	BootAttempts     int          `json:"boot_attempts,omitempty"`      // OpenRC 切换后的启动次数（兼容旧 state.json，默认 0）
	LastBootAt       int64        `json:"last_boot_at,omitempty"`       // OpenRC 最近一次启动时间（Unix 秒）
	PendingDelivery  *OutboxEntry `json:"pending_delivery,omitempty"`   // H12: 与终态共享同一原子提交点的待报终态
	AckedDeliveryKey string       `json:"acked_delivery_key,omitempty"` // M07: 已收主控 ACK 的终态投递键，防重连后重复生成
	LegacyMigrated   bool         `json:"legacy_migrated,omitempty"`    // M07: 旧版 rolled_back 单次迁移水位
	StateGen         int64        `json:"state_gen,omitempty"`          // R5-08: state.json 持久递增代次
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
	if err := writeFileAtomicFn(statePath(dataDir), b, 0o600); err != nil {
		return fmt.Errorf("save upgrade state: %w", err)
	}
	return nil
}

// MarkUnconfirmed 写入未确认的升级状态（R5-08）：
// 覆盖 state.json 前在 outboxMu 保护下将上一任务尚未收到 ACK 的 PendingDelivery 幂等转存至 outbox.json，
// 并递增 StateGen，绝不丢失旧任务终态。
func MarkUnconfirmed(dataDir string, st State) error {
	outboxMu.Lock()
	defer outboxMu.Unlock()

	if oldSt, ok, err := LoadState(dataDir); err != nil {
		return fmt.Errorf("mark unconfirmed load existing state: %w", err)
	} else if ok {
		if oldSt.PendingDelivery != nil {
			pd := *oldSt.PendingDelivery
			k := deliveryKey(pd.DBInstanceID, pd.TaskUID, pd.UpgradeID, pd.Phase)
			if oldSt.AckedDeliveryKey == "" || oldSt.AckedDeliveryKey != k {
				if err := enqueueOutboxLocked(dataDir, pd); err != nil {
					return fmt.Errorf("mark unconfirmed preserve previous pending delivery: %w", err)
				}
			}
		}
		st.StateGen = oldSt.StateGen + 1
	} else if st.StateGen <= 0 {
		st.StateGen = 1
	}
	st.Phase = PhaseUnconfirmed
	st.PendingDelivery = nil
	st.AckedDeliveryKey = ""
	st.LegacyMigrated = false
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

// EvaluateConfirm 判断当前进程身份是否有权确认 st，以及距离观察期满还需等待多久（R2-08 / N09）。
// 返回 eligible=false 表示当前进程不匹配该升级任务（例如旧进程、旧代次、版本/摘要不符），绝不得确认。
// 观察期同时要求本进程实际连续存活满 window（主机关机时间不计入观察期）且距安装就绪时间满 window。
func EvaluateConfirm(st State, id ConfirmIdentity) (eligible bool, remaining time.Duration) {
	if st.Phase != PhaseUnconfirmed {
		return false, 0
	}
	// N09：必须具备本进程启动时间以证明连续存活时长
	if id.ProcessStartAt.IsZero() {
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
	// 3. 绑定 upgrade_id 与新进程代次；
	// OpenRC 或断电重启后续观察（BootObserved）由服务管理器拉起无继承 env，按启动时间严格排除旧进程。
	if st.Mode == "openrc" || st.BootObserved {
		if id.Generation != "" && st.Generation != "" && id.Generation != st.Generation {
			return false, 0
		}
		if id.UpgradeID > 0 && st.UpgradeID > 0 && id.UpgradeID != st.UpgradeID {
			return false, 0
		}
		if id.ProcessStartAt.Before(st.SwitchedTime()) {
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
			if id.ProcessStartAt.Before(st.SwitchedTime()) {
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
	// N09：观察期按本进程实际连续运行时长与安装就绪时长取更严格者，主机关机时间不算。
	uptime := now.Sub(id.ProcessStartAt)
	sinceReady := now.Sub(st.ReadyTime())
	var rem time.Duration
	if uptime < win {
		rem = win - uptime
	}
	if sinceReady < win {
		if r := win - sinceReady; r > rem {
			rem = r
		}
	}
	if rem > 0 {
		return true, rem
	}
	return true, 0
}

// ConfirmWithIdentity 是升级确认的唯一入口（N09 / H12）：
// 仅在当前进程完全匹配目标升级任务、且本进程实际连续存活满观察期后，
// 通过单次原子写入同时提交 confirmed 状态与待报 PendingDelivery，避免 outbox 与 state.json 分裂。
func ConfirmWithIdentity(dataDir string, id ConfirmIdentity) (State, bool, error) {
	outboxMu.Lock()
	defer outboxMu.Unlock()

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
	gen := strings.TrimSpace(id.Generation)
	if gen == "" {
		gen = st.Generation
	}
	sha := strings.TrimSpace(id.BinarySHA256)
	if sha == "" {
		sha = st.TargetSHA256
	}
	entry := OutboxEntry{
		UpgradeID:    st.UpgradeID,
		TaskUID:      st.TaskUID,
		DBInstanceID: st.DBInstanceID,
		OK:           true,
		Version:      st.TargetVersion,
		Phase:        string(PhaseConfirmed),
		BinarySHA256: sha,
		Generation:   gen,
		CreatedAt:    now.Unix(),
	}
	st.Phase = PhaseConfirmed
	st.ConfirmedAt = now.Unix()
	st.Message = "confirmed stable"
	st.PendingDelivery = &entry
	st.AckedDeliveryKey = ""
	st.StateGen++
	if err := saveState(dataDir, st); err != nil {
		return State{}, false, err
	}
	return st, true, nil
}

// CheckRollback 在 systemd ExecStartPre（zproxy-agent -check-rollback）时执行（N09 / N10）：
//   - 先按摘要恢复未完成的安装/回滚 journal；
//   - 若存在未确认升级且距就绪时间在 window 内，通过回滚 journal 原子恢复 .prev 并记录 rolled_back + outbox；
//   - 若距就绪时间已超过 window（例如主机关机超过观察期后首次启动），绝不写 confirmed，而是重置就绪时间并标记
//     BootObserved=true，交由随后启动的新进程连续运行满观察期后再经 ConfirmWithIdentity 确认。
func CheckRollback(dataDir, fallbackBinPath string, now time.Time, window time.Duration) (bool, State, error) {
	if window <= 0 {
		window = DefaultConfirmWindow
	}
	// R2-07 / N10：先按摘要恢复可能因掉电/kill -9 中断的安装或回滚 journal，再检查 state.json。
	rec, err := RecoverInstallJournal(dataDir)
	if err != nil {
		return false, State{}, err
	}
	if rec.Found && rec.Action == JournalRecoveryRolledBack && rec.Journal.Op == JournalOpRollback {
		return true, rec.State, nil
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return false, State{}, err
	}
	if st.Phase != PhaseUnconfirmed {
		return false, st, nil
	}

	if now.Sub(st.ReadyTime()) > window {
		// N09：主机关机或重启超过观察期时绝不签发 confirmed，重置本轮启动的观察锚点继续观察。
		st.BootObserved = true
		st.LastBootAt = now.Unix()
		st.ReadyAtNano = now.UnixNano()
		st.Message = "restarted after confirm window without confirmation; continuing observation"
		if err := saveState(dataDir, st); err != nil {
			return false, st, fmt.Errorf("rollback check: save continued observation state: %w", err)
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
	reason := fmt.Sprintf("rolled_back: crashed within %s after upgrading to %s, restored %s",
		window, st.TargetVersion, st.PrevVersion)
	rbSt, err := runRollbackTransaction(dataDir, st, targetBin, prevBin, reason)
	if err != nil {
		return false, rbSt, err
	}
	return true, rbSt, nil
}

// CheckOpenRCStartupRollback 在 ZPROXY_OPENRC=1 环境下于进程启动早期执行（N09 / N10）：
//   - 先按摘要恢复未完成的安装/回滚 journal；
//   - 绝不写 confirmed（即使主机关机超过观察期后首次启动，也只进入继续观察）；
//   - 若为切换后首次启动（BootAttempts == 0），记录 BootAttempts=1、LastBootAt 与 ReadyAtNano，继续观察；
//   - 若 BootAttempts >= 1（未确认即再次启动）：
//     * 若距上次启动存活不足 crashThreshold（或连续未确认启动 >= 2 次），通过回滚 journal 恢复 .prev；
//     * 否则递增 BootAttempts、刷新 ReadyAtNano 继续观察。
func CheckOpenRCStartupRollback(dataDir, fallbackBinPath string, now time.Time, window, crashThreshold time.Duration) (bool, State, error) {
	if window <= 0 {
		window = DefaultConfirmWindow
	}
	if crashThreshold <= 0 {
		crashThreshold = DefaultOpenRCCrashThreshold
	}
	// R2-07 / N10：先恢复可能未完成的安装或回滚 journal。
	rec, err := RecoverInstallJournal(dataDir)
	if err != nil {
		return false, State{}, err
	}
	if rec.Found && rec.Action == JournalRecoveryRolledBack && rec.Journal.Op == JournalOpRollback {
		return true, rec.State, nil
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		return false, State{}, err
	}
	if st.Phase != PhaseUnconfirmed {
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
		st.ReadyAtNano = now.UnixNano()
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
	reason := fmt.Sprintf("rolled_back(openrc): crashed after %s (boot #%d) upgrading to %s, restored %s",
		lived.Truncate(time.Second), st.BootAttempts, st.TargetVersion, st.PrevVersion)
	rbSt, err := runRollbackTransaction(dataDir, st, targetBin, prevBin, reason)
	if err != nil {
		return false, rbSt, err
	}
	return true, rbSt, nil
}

// EnsureLegacyRolledBackInOutbox 兼容旧版未写 PendingDelivery/outbox 就落盘 PhaseRolledBack 的 state.json（N26 / M07）：
// 仅在尚未迁移且尚未被主控 ACK（AckedDeliveryKey 不匹配）时单次迁入 PendingDelivery，
// 避免 ACK 后再次重连重复生成回滚回报。
func EnsureLegacyRolledBackInOutbox(dataDir string) error {
	if dataDir == "" {
		return nil
	}
	outboxMu.Lock()
	defer outboxMu.Unlock()

	st, ok, err := LoadState(dataDir)
	if err != nil || !ok || st.Phase != PhaseRolledBack {
		return err
	}
	if st.LegacyMigrated || st.PendingDelivery != nil {
		return nil
	}
	key := deliveryKey(st.DBInstanceID, st.TaskUID, st.UpgradeID, string(PhaseRolledBack))
	if st.AckedDeliveryKey == key {
		st.LegacyMigrated = true
		return saveState(dataDir, st)
	}
	// 若旧版 outbox.json 中已存在记录，不再重复迁入
	if entries, oerr := loadOutboxLocked(dataDir); oerr == nil {
		for _, e := range entries {
			if outboxEntryMatchesExact(e, st.UpgradeID, st.TaskUID, st.DBInstanceID, string(PhaseRolledBack), st.Generation) {
				st.LegacyMigrated = true
				return saveState(dataDir, st)
			}
		}
	}
	st.LegacyMigrated = true
	st.PendingDelivery = &OutboxEntry{
		UpgradeID:    st.UpgradeID,
		TaskUID:      st.TaskUID,
		DBInstanceID: st.DBInstanceID,
		OK:           false,
		Version:      st.TargetVersion,
		Phase:        string(PhaseRolledBack),
		Error:        st.Message,
		BinarySHA256: st.TargetSHA256,
		Generation:   st.Generation,
		CreatedAt:    time.Now().Unix(),
	}
	return saveState(dataDir, st)
}
