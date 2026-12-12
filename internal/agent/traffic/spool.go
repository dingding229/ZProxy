package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const spoolSchemaVersion = 2

// ErrCorruptSpool 表示 spool 文件内容已损坏（JSON 解析失败或结构非法），
// 与临时 I/O 错误（权限不足、磁盘满、句柄耗尽等）区分，便于上层决定隔离还是降级自愈（M30）。
var ErrCorruptSpool = errors.New("traffic: corrupt spool file")

// CorruptSpoolError 携带损坏文件的精确路径，便于上层只隔离损坏文件而不误伤同目录其他 spool。
type CorruptSpoolError struct {
	Path string
	Err  error
}

func (e *CorruptSpoolError) Error() string {
	return fmt.Sprintf("%s (%s): %v", ErrCorruptSpool.Error(), filepath.Base(e.Path), e.Err)
}

func (e *CorruptSpoolError) Unwrap() error { return ErrCorruptSpool }

var genCounter atomic.Uint64

func nextGenID(now time.Time, pid int) string {
	n := genCounter.Add(1)
	return fmt.Sprintf("%d-%d-%d", now.UnixMilli(), pid, n)
}

type trafficBatch struct {
	Seq               uint64                    `json:"seq"`
	Time              int64                     `json:"time"`
	Items             []wire.TrafficItem        `json:"items,omitempty"`
	Forwards          []wire.ForwardTraffic     `json:"forwards,omitempty"`
	ConnEvents        []wire.ConnEvent          `json:"conn_events,omitempty"`
	ConnEventsDropped uint64                    `json:"conn_events_dropped,omitempty"`
	Outbounds         []wire.OutboundTraffic    `json:"outbounds,omitempty"`
	RuleHits          []wire.RuleHit            `json:"rule_hits,omitempty"`
	NetSnapshots      []wire.NetCounterSnapshot `json:"net_snapshots,omitempty"`
}

func (b *trafficBatch) hasData() bool {
	return b != nil && (len(b.Items) > 0 || len(b.Forwards) > 0 || len(b.ConnEvents) > 0 ||
		b.ConnEventsDropped > 0 || len(b.Outbounds) > 0 || len(b.RuleHits) > 0 || len(b.NetSnapshots) > 0)
}

func (b *trafficBatch) clone() trafficBatch {
	cp := *b
	cp.Items = append([]wire.TrafficItem(nil), b.Items...)
	cp.Forwards = append([]wire.ForwardTraffic(nil), b.Forwards...)
	cp.ConnEvents = append([]wire.ConnEvent(nil), b.ConnEvents...)
	cp.Outbounds = append([]wire.OutboundTraffic(nil), b.Outbounds...)
	cp.RuleHits = append([]wire.RuleHit(nil), b.RuleHits...)
	cp.NetSnapshots = append([]wire.NetCounterSnapshot(nil), b.NetSnapshots...)
	return cp
}

func (b *trafficBatch) toWireReport(online []wire.OnlineUser) wire.TrafficReport {
	return wire.TrafficReport{
		Seq:               b.Seq,
		Time:              b.Time,
		Items:             append([]wire.TrafficItem(nil), b.Items...),
		Online:            online,
		Forwards:          append([]wire.ForwardTraffic(nil), b.Forwards...),
		ConnEvents:        append([]wire.ConnEvent(nil), b.ConnEvents...),
		ConnEventsDropped: b.ConnEventsDropped,
		Outbounds:         append([]wire.OutboundTraffic(nil), b.Outbounds...),
		RuleHits:          append([]wire.RuleHit(nil), b.RuleHits...),
		NetSnapshots:      append([]wire.NetCounterSnapshot(nil), b.NetSnapshots...),
	}
}

type spoolFile struct {
	Version int            `json:"version"`
	GenID   string         `json:"gen_id"`
	PID     int            `json:"pid"`
	LastSeq uint64         `json:"last_seq"`
	Unsent  bool           `json:"unsent,omitempty"`
	Batches []trafficBatch `json:"batches,omitempty"`
}

// legacyPendingState 兼容旧版 0.0.15/0.0.16 的 traffic-pending.json 格式。
type legacyPendingState struct {
	Seq               uint64                 `json:"seq"`
	Time              int64                  `json:"time"`
	Items             []wire.TrafficItem     `json:"items"`
	Forwards          []wire.ForwardTraffic  `json:"forwards,omitempty"`
	ConnEvents        []wire.ConnEvent       `json:"conn_events,omitempty"`
	ConnEventsDropped uint64                 `json:"conn_events_dropped,omitempty"`
	Outbounds         []wire.OutboundTraffic `json:"outbounds,omitempty"`
	RuleHits          []wire.RuleHit         `json:"rule_hits,omitempty"`
	Buffered          *legacyPendingState    `json:"buffered,omitempty"`
}

func (p *legacyPendingState) hasData() bool {
	return p != nil && (len(p.Items) > 0 || len(p.Forwards) > 0 || len(p.ConnEvents) > 0 ||
		p.ConnEventsDropped > 0 || len(p.Outbounds) > 0 || len(p.RuleHits) > 0)
}

func readSpoolFile(path string) (spoolFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return spoolFile{}, fmt.Errorf("traffic: read spool %s: %w", filepath.Base(path), err)
	}
	var sf spoolFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return spoolFile{}, &CorruptSpoolError{Path: path, Err: err}
	}
	if sf.Version != spoolSchemaVersion {
		return spoolFile{}, &CorruptSpoolError{Path: path, Err: fmt.Errorf("unsupported version %d", sf.Version)}
	}
	return sf, nil
}

func writeSpoolFileAtomic(path string, sf spoolFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir spool dir: %w", err)
	}
	sf.Version = spoolSchemaVersion
	b, err := json.Marshal(&sf)
	if err != nil {
		return fmt.Errorf("traffic: marshal spool: %w", err)
	}
	if err := safego.WriteFileAtomicSync(path, b, 0o600); err != nil {
		return fmt.Errorf("traffic: write spool %s: %w", filepath.Base(path), err)
	}
	return nil
}

func readLegacyPendingFile(path string) (*legacyPendingState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("traffic: read legacy pending: %w", err)
	}
	var st legacyPendingState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, &CorruptSpoolError{Path: path, Err: err}
	}
	return &st, nil
}

func readLegacyLastSeq(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("traffic: read legacy last_seq: %w", err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, &CorruptSpoolError{Path: path, Err: err}
	}
	return v, nil
}

func lockFilePathForActive(activePath string) string {
	if activePath == "" {
		return ""
	}
	if strings.HasSuffix(activePath, ".json") {
		return strings.TrimSuffix(activePath, ".json") + ".lock"
	}
	return activePath + ".lock"
}

func walFilePathForActive(activePath string) string {
	if activePath == "" {
		return ""
	}
	if strings.HasSuffix(activePath, ".json") {
		return strings.TrimSuffix(activePath, ".json") + ".wal"
	}
	return activePath + ".wal"
}

// walEntry 是 active-<genID>.wal 的单条追加日志（NDJSON），避免每次 30s 采样/ACK 全量重写整个队列（R-09）。
type walEntry struct {
	Op      string         `json:"op"` // "add" | "ack" | "prune"
	Seq     uint64         `json:"seq,omitempty"`
	LastSeq uint64         `json:"last_seq,omitempty"`
	Cutoff  int64          `json:"cutoff,omitempty"`
	Batches []trafficBatch `json:"batches,omitempty"`
}

func appendWALEntry(walPath string, entry walEntry) (int, error) {
	if err := os.MkdirAll(filepath.Dir(walPath), 0o700); err != nil {
		return 0, fmt.Errorf("traffic: mkdir wal dir: %w", err)
	}
	b, err := json.Marshal(&entry)
	if err != nil {
		return 0, fmt.Errorf("traffic: marshal wal entry: %w", err)
	}
	b = append(b, '\n')
	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("traffic: open wal %s: %w", filepath.Base(walPath), err)
	}
	n, werr := f.Write(b)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		return n, fmt.Errorf("traffic: write wal %s: %w", filepath.Base(walPath), werr)
	}
	if cerr != nil {
		return n, fmt.Errorf("traffic: close wal %s: %w", filepath.Base(walPath), cerr)
	}
	return n, nil
}

// readSpoolWithWAL 先读取 checkpoint（active-*.json），再重放对应的增量追加日志（active-*.wal）。
func readSpoolWithWAL(activePath string) (spoolFile, error) {
	var sf spoolFile
	hasBase := false
	if b, err := os.ReadFile(activePath); err == nil {
		if err := json.Unmarshal(b, &sf); err != nil {
			return spoolFile{}, &CorruptSpoolError{Path: activePath, Err: err}
		}
		if sf.Version != spoolSchemaVersion {
			return spoolFile{}, &CorruptSpoolError{Path: activePath, Err: fmt.Errorf("unsupported version %d", sf.Version)}
		}
		hasBase = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return spoolFile{}, fmt.Errorf("traffic: read spool %s: %w", filepath.Base(activePath), err)
	}

	walPath := walFilePathForActive(activePath)
	wb, err := os.ReadFile(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !hasBase {
				return spoolFile{}, os.ErrNotExist
			}
			return sf, nil
		}
		return spoolFile{}, fmt.Errorf("traffic: read wal %s: %w", filepath.Base(walPath), err)
	}

	sf.Version = spoolSchemaVersion
	lines := strings.Split(string(wb), "\n")
	for i, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		var entry walEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			// 若是文件末尾未换行的半截记录（如 SIGKILL 写盘中断），忽略该残缺尾行；中间行损坏则报错。
			if i == len(lines)-1 && !strings.HasSuffix(string(wb), "\n") {
				break
			}
			return spoolFile{}, &CorruptSpoolError{Path: walPath, Err: err}
		}
		if entry.LastSeq > sf.LastSeq {
			sf.LastSeq = entry.LastSeq
		}
		switch entry.Op {
		case "add":
			sf.Batches = append(sf.Batches, entry.Batches...)
		case "ack":
			if len(sf.Batches) > 0 && sf.Batches[0].Seq == entry.Seq {
				sf.Batches = sf.Batches[1:]
			}
		case "prune":
			if entry.Cutoff > 0 && len(sf.Batches) > 0 {
				kept := sf.Batches[:0]
				for _, b := range sf.Batches {
					if b.Time > 0 && b.Time < entry.Cutoff {
						continue
					}
					kept = append(kept, b)
				}
				sf.Batches = append([]trafficBatch(nil), kept...)
			}
		}
	}
	return sf, nil
}

func writeLegacyLastSeq(path string, lastSeq uint64) error {
	if path == "" || lastSeq == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir legacy last_seq dir: %w", err)
	}
	return safego.WriteFileAtomicSync(path, []byte(strconv.FormatUint(lastSeq, 10)+"\n"), 0o600)
}

func writeLegacyPending(path string, st legacyPendingState) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir legacy pending dir: %w", err)
	}
	b, err := json.Marshal(&st)
	if err != nil {
		return fmt.Errorf("traffic: marshal legacy pending: %w", err)
	}
	return safego.WriteFileAtomicSync(path, b, 0o600)
}

// acquireSpoolLock 以非阻塞独占 flock(LOCK_EX|LOCK_NB) 检测并接管 spool 世代锁。
// 返回 acquired=false, err=nil 表示锁正被存活持有者占用；acquired=true 表示原持有者已退出（不受 PID 复用影响）。
func acquireSpoolLock(lockPath string) (*os.File, bool, error) {
	if lockPath == "" {
		return nil, false, nil
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, false, fmt.Errorf("traffic: mkdir lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("traffic: open lock %s: %w", filepath.Base(lockPath), err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("traffic: flock %s: %w", filepath.Base(lockPath), err)
	}
	return f, true, nil
}

func releaseSpoolLock(f *os.File, removePath string) {
	if f == nil {
		return
	}
	if removePath != "" {
		_ = os.Remove(removePath)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

func quarantineCorruptFile(path string, now time.Time) string {
	corruptPath := fmt.Sprintf("%s.corrupt.%d", path, now.UnixNano())
	if err := os.Rename(path, corruptPath); err != nil {
		return ""
	}
	return corruptPath
}
