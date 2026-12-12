package traffic

import (
	"crypto/sha256"
	"encoding/hex"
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
	Version            int            `json:"version"`
	GenID              string         `json:"gen_id"`
	PID                int            `json:"pid"`
	Epoch              uint64         `json:"epoch,omitempty"`                // 单调递增的 checkpoint 代号，WAL 重放仅接受匹配当前 Epoch 且 LSN 更晚的记录（R2-01）
	LastLSN            uint64         `json:"last_lsn,omitempty"`             // checkpoint 已包含的 WAL 最大 LSN（R2-01）
	LastSeq            uint64         `json:"last_seq"`
	LastAckedSeq       uint64         `json:"last_acked_seq,omitempty"`       // 已获主控 ACK 或已发重排的最高水位，用于分段加载时保证 Seq 严格递增（FA-H-01）
	Unsent             bool           `json:"unsent,omitempty"`
	TransferID         string         `json:"transfer_id,omitempty"`          // 不可变交接 ID，接收方 checkpoint 原子保存以防重复接管（R2-02）
	SupersedesGen      string         `json:"supersedes_gen,omitempty"`       // drain-handoff 取代的同世代 active-<gen>，防删 active 前崩溃导致重复接管
	AdoptedTransferIDs []string       `json:"adopted_transfer_ids,omitempty"` // 已原子接管落盘的 handoff transfer ID 集合（R2-02）
	AdoptedHashes      []string       `json:"adopted_hashes,omitempty"`       // 已接管落盘的源文件内容摘要（兼容无 transfer_id 的旧文件，R2-02）
	Batches            []trafficBatch `json:"batches,omitempty"`              // 队头内存窗口（<= maxQueued）
	SpillFiles         []string       `json:"spill_files,omitempty"`          // N23：超出 maxQueued 时落盘的有序分段文件名列表（位于 spoolDir）
	TailBatches        []trafficBatch `json:"tail_batches,omitempty"`         // N23：存在 spill_files 时的尾部缓冲窗口（严格晚于 spill_files）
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

func hashBytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func readSpoolFile(path string) (spoolFile, error) {
	sf, _, err := readSpoolFileWithHash(path)
	return sf, err
}

func readSpoolFileWithHash(path string) (spoolFile, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return spoolFile{}, "", fmt.Errorf("traffic: read spool %s: %w", filepath.Base(path), err)
	}
	var sf spoolFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return spoolFile{}, "", &CorruptSpoolError{Path: path, Err: err}
	}
	if sf.Version != spoolSchemaVersion {
		return spoolFile{}, "", &CorruptSpoolError{Path: path, Err: fmt.Errorf("unsupported version %d", sf.Version)}
	}
	return sf, hashBytesHex(b), nil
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
	// R2-27/N17：原子替换目录项后同步父目录，并将打开/Sync 错误上抛。
	if err := syncDir(filepath.Dir(path)); err != nil {
		return err
	}
	return nil
}

func readLegacyPendingFile(path string) (*legacyPendingState, error) {
	st, _, err := readLegacyPendingFileWithHash(path)
	return st, err
}

func readLegacyPendingFileWithHash(path string) (*legacyPendingState, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("traffic: read legacy pending: %w", err)
	}
	var st legacyPendingState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, "", &CorruptSpoolError{Path: path, Err: err}
	}
	return &st, hashBytesHex(b), nil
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
// Epoch 与 LSN 必须满足 (entry.Epoch == sf.Epoch && entry.LSN > sf.LastLSN) 才会被重放（R2-01 崩溃幂等）。
type walEntry struct {
	Op      string         `json:"op"` // "add" | "ack" | "prune"
	Epoch   uint64         `json:"epoch,omitempty"`
	LSN     uint64         `json:"lsn,omitempty"`
	Seq     uint64         `json:"seq,omitempty"`
	LastSeq uint64         `json:"last_seq,omitempty"`
	Cutoff  int64          `json:"cutoff,omitempty"`
	Batches []trafficBatch `json:"batches,omitempty"`
}

func appendWALEntry(walPath string, entry walEntry) (int, error) {
	dir := filepath.Dir(walPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("traffic: mkdir wal dir: %w", err)
	}
	_, statErr := os.Stat(walPath)
	created := errors.Is(statErr, os.ErrNotExist)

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
	// R2-27/N17：首次创建 WAL 文件时同步父目录，确保断电后新目录项不丢失；错误必须上抛。
	if created {
		if err := syncDir(dir); err != nil {
			return n, err
		}
	}
	return n, nil
}

// readSpoolWithWAL 先读取 checkpoint（active-*.json），再重放对应的增量追加日志（active-*.wal）。
func readSpoolWithWAL(activePath string) (spoolFile, error) {
	sf, _, err := readSpoolWithWALAndHash(activePath)
	return sf, err
}

func readSpoolWithWALAndHash(activePath string) (spoolFile, string, error) {
	var sf spoolFile
	hasBase := false
	h := sha256.New()
	if b, err := os.ReadFile(activePath); err == nil {
		if err := json.Unmarshal(b, &sf); err != nil {
			return spoolFile{}, "", &CorruptSpoolError{Path: activePath, Err: err}
		}
		if sf.Version != spoolSchemaVersion {
			return spoolFile{}, "", &CorruptSpoolError{Path: activePath, Err: fmt.Errorf("unsupported version %d", sf.Version)}
		}
		hasBase = true
		_, _ = h.Write(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return spoolFile{}, "", fmt.Errorf("traffic: read spool %s: %w", filepath.Base(activePath), err)
	}

	walPath := walFilePathForActive(activePath)
	wb, err := os.ReadFile(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !hasBase {
				return spoolFile{}, "", os.ErrNotExist
			}
			return sf, hex.EncodeToString(h.Sum(nil)[:16]), nil
		}
		return spoolFile{}, "", fmt.Errorf("traffic: read wal %s: %w", filepath.Base(walPath), err)
	}
	_, _ = h.Write([]byte{'\x00'})
	_, _ = h.Write(wb)

	// 追踪 checkpoint 中已存在的批次 Seq，保证即使面对无 Epoch 的旧 WAL 重放也不会重复追加同一批次（T-01）。
	seenSeqs := make(map[uint64]struct{}, len(sf.Batches)+len(sf.TailBatches))
	for _, b := range sf.Batches {
		if b.Seq > 0 {
			seenSeqs[b.Seq] = struct{}{}
		}
	}
	for _, b := range sf.TailBatches {
		if b.Seq > 0 {
			seenSeqs[b.Seq] = struct{}{}
		}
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
			return spoolFile{}, "", &CorruptSpoolError{Path: walPath, Err: err}
		}
		// R2-01：若 checkpoint 已记录 Epoch，则严格跳过不属于当前 Epoch 或 LSN <= checkpoint.LastLSN 的旧 WAL 记录。
		if hasBase && sf.Epoch > 0 {
			if entry.Epoch != sf.Epoch {
				continue
			}
			if entry.LSN > 0 && entry.LSN <= sf.LastLSN {
				continue
			}
		}
		if entry.LSN > sf.LastLSN {
			sf.LastLSN = entry.LSN
		}
		if entry.LastSeq > sf.LastSeq {
			sf.LastSeq = entry.LastSeq
		}
		switch entry.Op {
		case "add":
			for _, b := range entry.Batches {
				if b.Seq > 0 {
					if _, dup := seenSeqs[b.Seq]; dup {
						continue
					}
					seenSeqs[b.Seq] = struct{}{}
				}
				if len(sf.SpillFiles) > 0 || len(sf.TailBatches) > 0 {
					sf.TailBatches = append(sf.TailBatches, b)
				} else {
					sf.Batches = append(sf.Batches, b)
				}
			}
		case "ack":
			if len(sf.Batches) > 0 && sf.Batches[0].Seq == entry.Seq {
				delete(seenSeqs, sf.Batches[0].Seq)
				sf.Batches = sf.Batches[1:]
			}
			// R5-01：回放有效 ACK 必须同步推进已确认水位，防止重启后 refillFromSpillLocked 丢失重编号下界。
			if entry.Seq > sf.LastAckedSeq {
				sf.LastAckedSeq = entry.Seq
			}
			if entry.Seq > sf.LastSeq {
				sf.LastSeq = entry.Seq
			}
		case "prune":
			if entry.Cutoff > 0 && len(sf.Batches) > 0 {
				kept := sf.Batches[:0]
				for _, b := range sf.Batches {
					if b.Time > 0 && b.Time < entry.Cutoff {
						delete(seenSeqs, b.Seq)
						continue
					}
					kept = append(kept, b)
				}
				sf.Batches = append([]trafficBatch(nil), kept...)
			}
		}
	}
	return sf, hex.EncodeToString(h.Sum(nil)[:16]), nil
}

// onSyncDir 仅供测试观测或注入父目录 fsync 故障（R2-27 / N17），生产环境恒为 nil。
var onSyncDir func(dir string) error

// syncDir 同步父目录并上抛打开/Sync/关闭错误，上层不得在目录同步失败时宣称持久化成功（N17）。
func syncDir(dir string) error {
	if dir == "" {
		return nil
	}
	if fn := onSyncDir; fn != nil {
		if err := fn(dir); err != nil {
			return fmt.Errorf("traffic: sync dir %s: %w", filepath.Base(dir), err)
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("traffic: open dir %s for sync: %w", filepath.Base(dir), err)
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil {
		return fmt.Errorf("traffic: sync dir %s: %w", filepath.Base(dir), serr)
	}
	if cerr != nil {
		return fmt.Errorf("traffic: close dir %s: %w", filepath.Base(dir), cerr)
	}
	return nil
}

func writeLegacyLastSeq(path string, lastSeq uint64) error {
	if path == "" || lastSeq == 0 {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir legacy last_seq dir: %w", err)
	}
	if err := safego.WriteFileAtomicSync(path, []byte(strconv.FormatUint(lastSeq, 10)+"\n"), 0o600); err != nil {
		return err
	}
	return syncDir(dir)
}

func writeLegacyPending(path string, st legacyPendingState) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir legacy pending dir: %w", err)
	}
	b, err := json.Marshal(&st)
	if err != nil {
		return fmt.Errorf("traffic: marshal legacy pending: %w", err)
	}
	if err := safego.WriteFileAtomicSync(path, b, 0o600); err != nil {
		return err
	}
	return syncDir(dir)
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
	_ = syncDir(filepath.Dir(path))
	return corruptPath
}
