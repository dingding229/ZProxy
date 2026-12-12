package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zproxy/internal/safego"
)

var outboxMu sync.Mutex

// OutboxEntry 是持久化在 <data_dir>/upgrade/outbox.json 中的升级终态待报记录（N26）。
// 只有在收到主控按任务 ID 幂等返回的 upgrade.result.ack 后才从磁盘清除，
// 绝不通过将 state.json 改写为 confirmed 来标记已投递。
type OutboxEntry struct {
	UpgradeID    int64  `json:"upgrade_id"`
	OK           bool   `json:"ok"`
	Version      string `json:"version"`
	Phase        string `json:"phase"`
	Error        string `json:"error,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	Generation   string `json:"generation,omitempty"`
	CreatedAt    int64  `json:"created_at"`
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
	if len(b) == 0 || json.Unmarshal(b, &entries) != nil {
		corruptPath := fmt.Sprintf("%s.corrupt.%d", p, time.Now().Unix())
		_ = renameFn(p, corruptPath)
		_ = syncDirFn(filepath.Dir(p))
		return nil, fmt.Errorf("parse upgrade outbox (quarantined to %s)", corruptPath)
	}
	return entries, nil
}

func saveOutboxLocked(dataDir string, entries []OutboxEntry) error {
	p := outboxPath(dataDir)
	if len(entries) == 0 {
		if err := removeFn(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove empty upgrade outbox: %w", err)
		}
		_ = syncDirFn(filepath.Dir(p))
		return nil
	}
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal upgrade outbox: %w", err)
	}
	if err := safego.WriteFileAtomicSync(p, b, 0o600); err != nil {
		return fmt.Errorf("save upgrade outbox: %w", err)
	}
	return nil
}

// EnqueueOutbox 幂等写入一条升级终态待报记录到持久 outbox（N26）。
func EnqueueOutbox(dataDir string, entry OutboxEntry) error {
	if dataDir == "" {
		return errors.New("upgrade: empty dataDir for outbox")
	}
	outboxMu.Lock()
	defer outboxMu.Unlock()

	entries, err := loadOutboxLocked(dataDir)
	if err != nil {
		// 坏文件已被隔离，重新初始化
		entries = nil
	}
	if entry.CreatedAt == 0 {
		entry.CreatedAt = time.Now().Unix()
	}
	replaced := false
	for i := range entries {
		if entries[i].UpgradeID == entry.UpgradeID &&
			entries[i].Phase == entry.Phase &&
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

// LoadOutbox 读取所有尚未被主控 ACK 的升级终态待报记录（N26）。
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
	return append([]OutboxEntry(nil), entries...), nil
}

// AckOutbox 按任务 ID（及可选 phase）幂等清除已确认入库的待报记录（N26）。
func AckOutbox(dataDir string, upgradeID int64, phase string) (bool, error) {
	if dataDir == "" {
		return false, nil
	}
	outboxMu.Lock()
	defer outboxMu.Unlock()

	entries, err := loadOutboxLocked(dataDir)
	if err != nil || len(entries) == 0 {
		return false, err
	}
	kept := make([]OutboxEntry, 0, len(entries))
	removed := false
	for _, e := range entries {
		matchID := upgradeID > 0 && e.UpgradeID == upgradeID
		matchLegacy := upgradeID == 0 && e.UpgradeID == 0
		matchPhase := phase == "" || strings.EqualFold(e.Phase, phase)
		if (matchID || matchLegacy) && matchPhase {
			removed = true
			continue
		}
		kept = append(kept, e)
	}
	if !removed {
		return false, nil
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
	if err := safego.WriteFileAtomicSync(maintenancePath(dataDir), b, 0o600); err != nil {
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
