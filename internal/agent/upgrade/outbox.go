package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var outboxMu sync.Mutex

// OutboxEntry 是持久化在 <data_dir>/upgrade/outbox.json 或 state.json.pending_delivery 中的升级终态待报记录（N26 / H11 / H12）。
// 只有在收到主控按任务 ID 幂等返回的 upgrade.result.ack 后才从磁盘清除，
// 绝不通过将 state.json 改写为 confirmed 来标记已投递。
type OutboxEntry struct {
	UpgradeID    int64  `json:"upgrade_id"`
	TaskUID      string `json:"task_uid,omitempty"`
	DBInstanceID string `json:"db_instance_id,omitempty"`
	OK           bool   `json:"ok"`
	Version      string `json:"version"`
	Phase        string `json:"phase"`
	Error        string `json:"error,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	Generation   string `json:"generation,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

// CorruptOutboxError 表示 outbox.json 文件内容确实损坏（空文件或非法 JSON）并已被隔离，
// 用于与普通 I/O 读取错误（EACCES/EIO 等）严格区分，防止临时 I/O 错误误清旧队列（H12）。
type CorruptOutboxError struct {
	Path string
	Err  error
}

func (e *CorruptOutboxError) Error() string {
	return fmt.Sprintf("parse upgrade outbox (quarantined to %s): %v", e.Path, e.Err)
}

func (e *CorruptOutboxError) Unwrap() error {
	return e.Err
}

func deliveryKey(taskUID string, upgradeID int64, phase string) string {
	return fmt.Sprintf("%s:%d:%s", strings.TrimSpace(taskUID), upgradeID, strings.ToLower(strings.TrimSpace(phase)))
}

func outboxEntryMatches(e OutboxEntry, upgradeID int64, taskUID, phase string) bool {
	if taskUID != "" && e.TaskUID != "" && strings.TrimSpace(e.TaskUID) != strings.TrimSpace(taskUID) {
		return false
	}
	matchID := upgradeID > 0 && e.UpgradeID == upgradeID
	matchLegacy := upgradeID == 0 && e.UpgradeID == 0
	if !matchID && !matchLegacy {
		return false
	}
	if phase != "" && !strings.EqualFold(e.Phase, phase) {
		return false
	}
	return true
}

func outboxPath(dataDir string) string {
	return filepath.Join(dataDir, "upgrade", "outbox.json")
}

func loadOutboxLocked(dataDir string) ([]OutboxEntry, error) {
	p := outboxPath(dataDir)
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read upgrade outbox: %w", err)
	}
	var entries []OutboxEntry
	var parseErr error
	if len(b) == 0 {
		parseErr = errors.New("empty file")
	} else {
		parseErr = json.Unmarshal(b, &entries)
	}
	if parseErr != nil {
		corruptPath := fmt.Sprintf("%s.corrupt.%d", p, time.Now().Unix())
		_ = renameFn(p, corruptPath)
		_ = syncDirFn(filepath.Dir(p))
		return nil, &CorruptOutboxError{Path: corruptPath, Err: parseErr}
	}
	return entries, nil
}

func saveOutboxLocked(dataDir string, entries []OutboxEntry) error {
	p := outboxPath(dataDir)
	if len(entries) == 0 {
		if err := removeFn(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove empty upgrade outbox: %w", err)
		}
		if err := syncDirFn(filepath.Dir(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("sync dir after removing empty upgrade outbox: %w", err)
		}
		return nil
	}
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal upgrade outbox: %w", err)
	}
	if err := writeFileAtomicFn(p, b, 0o600); err != nil {
		return fmt.Errorf("save upgrade outbox: %w", err)
	}
	return nil
}

// EnqueueOutbox 幂等写入一条升级终态待报记录到持久 outbox（N26 / H12）。
// 仅在文件确实损坏（CorruptOutboxError）时重建空队列；普通 I/O 读取错误必须上抛，绝不覆盖旧队列。
func EnqueueOutbox(dataDir string, entry OutboxEntry) error {
	if dataDir == "" {
		return errors.New("upgrade: empty dataDir for outbox")
	}
	outboxMu.Lock()
	defer outboxMu.Unlock()

	entries, err := loadOutboxLocked(dataDir)
	if err != nil {
		var ce *CorruptOutboxError
		if !errors.As(err, &ce) {
			return err
		}
		// 仅明确损坏且已隔离的文件才重建空队列
		entries = nil
	}
	if entry.CreatedAt == 0 {
		entry.CreatedAt = time.Now().Unix()
	}
	replaced := false
	for i := range entries {
		if entries[i].UpgradeID == entry.UpgradeID &&
			entries[i].TaskUID == entry.TaskUID &&
			strings.EqualFold(entries[i].Phase, entry.Phase) &&
			normalizeVersionToken(entries[i].Version) == normalizeVersionToken(entry.Version) {
			entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, entry)
	}
	return saveOutboxLocked(dataDir, entries)
}

// LoadOutbox 读取所有尚未被主控 ACK 的升级终态待报记录（N26 / H12）。
// 合并 state.json 中与终态共享同一原子提交点的 PendingDelivery 以及 outbox.json 中的队列项。
func LoadOutbox(dataDir string) ([]OutboxEntry, error) {
	if dataDir == "" {
		return nil, nil
	}
	outboxMu.Lock()
	defer outboxMu.Unlock()

	entries, err := loadOutboxLocked(dataDir)
	if err != nil {
		return nil, err
	}
	out := make([]OutboxEntry, 0, len(entries)+1)
	seen := make(map[string]struct{}, len(entries)+1)
	if st, ok, serr := LoadState(dataDir); serr == nil && ok && st.PendingDelivery != nil {
		pd := *st.PendingDelivery
		k := deliveryKey(pd.TaskUID, pd.UpgradeID, pd.Phase)
		if st.AckedDeliveryKey == "" || st.AckedDeliveryKey != k {
			out = append(out, pd)
			seen[k] = struct{}{}
		}
	}
	for _, e := range entries {
		k := deliveryKey(e.TaskUID, e.UpgradeID, e.Phase)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, e)
	}
	return out, nil
}

// AckOutbox 按任务 ID（及可选 phase）幂等清除已确认入库的待报记录（N26）。
func AckOutbox(dataDir string, upgradeID int64, phase string) (bool, error) {
	return AckOutboxWithTaskUID(dataDir, upgradeID, "", phase)
}

// AckOutboxWithTaskUID 按任务 ID + TaskUID（及可选 phase）幂等清除已确认入库的待报记录（N26 / H11 / H12 / M07）。
// 同时在 state.json 原子记录 AckedDeliveryKey 水位，避免重连后重复生成已确认终态。
func AckOutboxWithTaskUID(dataDir string, upgradeID int64, taskUID, phase string) (bool, error) {
	if dataDir == "" {
		return false, nil
	}
	outboxMu.Lock()
	defer outboxMu.Unlock()

	removed := false

	// 1. 原子清理 state.json 中的 PendingDelivery 并写入 AckedDeliveryKey 水位（H12 / M07）
	if st, ok, serr := LoadState(dataDir); serr == nil && ok && st.PendingDelivery != nil {
		if outboxEntryMatches(*st.PendingDelivery, upgradeID, taskUID, phase) {
			st.AckedDeliveryKey = deliveryKey(st.PendingDelivery.TaskUID, st.PendingDelivery.UpgradeID, st.PendingDelivery.Phase)
			st.PendingDelivery = nil
			if err := saveState(dataDir, st); err != nil {
				return false, err
			}
			removed = true
		}
	}

	// 2. 清理 outbox.json 中的对应记录
	entries, err := loadOutboxLocked(dataDir)
	if err != nil {
		return removed, err
	}
	if len(entries) == 0 {
		return removed, nil
	}
	kept := make([]OutboxEntry, 0, len(entries))
	removedFile := false
	for _, e := range entries {
		if outboxEntryMatches(e, upgradeID, taskUID, phase) {
			removedFile = true
			continue
		}
		kept = append(kept, e)
	}
	if !removedFile {
		return removed, nil
	}
	if err := saveOutboxLocked(dataDir, kept); err != nil {
		return false, err
	}
	return true, nil
}

// MaintenanceState 记录因安装/回滚状态不确定而进入维护模式的诊断信息（N10）。
type MaintenanceState struct {
	Reason      string `json:"reason"`
	Detail      string `json:"detail"`
	DetectedAt  int64  `json:"detected_at"`
	BinPath     string `json:"bin_path,omitempty"`
	PrevBinPath string `json:"prev_bin_path,omitempty"`
	JournalPath string `json:"journal_path,omitempty"`
}

// MaintenanceRequiredError 表示升级/回滚状态无法确定，必须进入维护模式而非继续正常服务（N10）。
type MaintenanceRequiredError struct {
	Reason string
	Detail string
	Err    error
}

func (e *MaintenanceRequiredError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("upgrade maintenance required (%s): %s: %v", e.Reason, e.Detail, e.Err)
	}
	return fmt.Sprintf("upgrade maintenance required (%s): %s", e.Reason, e.Detail)
}

func (e *MaintenanceRequiredError) Unwrap() error {
	return e.Err
}

// IsMaintenanceRequired 判断错误是否要求进入维护模式。
func IsMaintenanceRequired(err error) bool {
	var me *MaintenanceRequiredError
	return errors.As(err, &me)
}

func maintenancePath(dataDir string) string {
	return filepath.Join(dataDir, "upgrade", "maintenance.json")
}

// SaveMaintenanceState 原子落盘维护模式诊断状态（N10），保留现场 journal/state 供人工排障。
func SaveMaintenanceState(dataDir string, ms MaintenanceState) error {
	if ms.DetectedAt == 0 {
		ms.DetectedAt = time.Now().Unix()
	}
	if ms.JournalPath == "" {
		ms.JournalPath = journalPath(dataDir)
	}
	b, err := json.MarshalIndent(ms, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal maintenance state: %w", err)
	}
	if err := writeFileAtomicFn(maintenancePath(dataDir), b, 0o600); err != nil {
		return fmt.Errorf("save maintenance state: %w", err)
	}
	return nil
}

// LoadMaintenanceState 读取维护模式诊断状态；不存在时返回 (zero, false, nil)。
func LoadMaintenanceState(dataDir string) (MaintenanceState, bool, error) {
	p := maintenancePath(dataDir)
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MaintenanceState{}, false, nil
		}
		return MaintenanceState{}, false, fmt.Errorf("read maintenance state: %w", err)
	}
	var ms MaintenanceState
	if len(b) == 0 || json.Unmarshal(b, &ms) != nil {
		return MaintenanceState{
			Reason:     "corrupt_maintenance_state",
			Detail:     "maintenance.json is empty or corrupt",
			DetectedAt: time.Now().Unix(),
		}, true, nil
	}
	return ms, true, nil
}

// MaintenanceClearResult 描述一次受控退出维护模式的校验与清理结果（M07）。
type MaintenanceClearResult struct {
	Existed            bool
	VerifiedBinPath    string
	VerifiedVersion    string
	VerifiedBinarySHA  string
	ArchivedJournal    string
}

// ClearMaintenanceState 在校验正式二进制可运行且检查残留 journal 后，受控清除维护模式标记（M07）。
// - 正式二进制不存在、不可执行或 -version 失败时拒绝清除；
// - 存在未完成 install-journal.json 时，默认拒绝清除（防止盲删现场）；仅在 force=true 时先归档 journal 再清除维护标记。
func ClearMaintenanceState(ctx context.Context, dataDir, fallbackBinPath string, force bool) (MaintenanceClearResult, error) {
	if dataDir == "" {
		return MaintenanceClearResult{}, errors.New("upgrade: empty dataDir")
	}
	ms, exists, err := LoadMaintenanceState(dataDir)
	if err != nil {
		return MaintenanceClearResult{}, err
	}
	if !exists {
		return MaintenanceClearResult{Existed: false}, nil
	}

	binPath := strings.TrimSpace(ms.BinPath)
	if binPath == "" {
		binPath = strings.TrimSpace(fallbackBinPath)
	}
	if binPath == "" {
		return MaintenanceClearResult{}, errors.New("clear maintenance: formal binary path is unknown")
	}
	st, err := os.Stat(binPath)
	if err != nil {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: stat formal binary %s: %w", binPath, err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: formal binary %s is not executable", binPath)
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, binPath, "-version").CombinedOutput()
	if err != nil {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: verify %s -version failed: %w (output: %s)", binPath, err, strings.TrimSpace(string(out)))
	}
	ver, err := ParseVersionOutput(strings.TrimSpace(string(out)))
	if err != nil {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: parse %s -version output failed: %w", binPath, err)
	}
	binSHA, err := fileSHA256(binPath)
	if err != nil {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: hash %s: %w", binPath, err)
	}

	var archivedJournal string
	jp := journalPath(dataDir)
	if _, jerr := os.Stat(jp); jerr == nil {
		if !force {
			return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: unresolved install journal exists at %s; inspect and pass -force after verifying binary %s (version=%s)", jp, binPath, ver)
		}
		archivedJournal = fmt.Sprintf("%s.archived.%d", jp, time.Now().Unix())
		if err := renameFn(jp, archivedJournal); err != nil {
			return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: archive journal %s -> %s: %w", jp, archivedJournal, err)
		}
		if err := syncDirFn(filepath.Dir(jp)); err != nil {
			return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: sync dir after archiving journal: %w", err)
		}
	} else if !errors.Is(jerr, os.ErrNotExist) {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: stat journal %s: %w", jp, jerr)
	}

	mp := maintenancePath(dataDir)
	if err := removeFn(mp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: remove %s: %w", mp, err)
	}
	if err := syncDirFn(filepath.Dir(mp)); err != nil {
		return MaintenanceClearResult{}, fmt.Errorf("clear maintenance: sync dir: %w", err)
	}
	return MaintenanceClearResult{
		Existed:           true,
		VerifiedBinPath:   binPath,
		VerifiedVersion:   ver,
		VerifiedBinarySHA: binSHA,
		ArchivedJournal:   archivedJournal,
	}, nil
}
