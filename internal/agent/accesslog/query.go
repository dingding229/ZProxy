package accesslog

import (
	"bufio"
	"container/heap"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"zproxy/internal/wire"
)

const (
	MaxQueryLimit     = 1000
	DefaultQueryLimit = 200
	MaxScanBytes      = 200 << 20 // 200 MB
	MaxScanDuration   = 5 * time.Second
)

// ExtractHost 从 "host:port" 或纯 host 中提取规范化（小写、去方括号/末尾点）的主机名或 IP。
func ExtractHost(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	return s
}

// ExtractRegDomain 从 destination（优先）或 destIP 中提取注册域（eTLD+1）。
// 若目标为 IP 地址或私有/未知后缀（如 .test / 单标签），回退为原 IP 或小写主机名。
func ExtractRegDomain(dest, destIP string) string {
	host := ExtractHost(dest)
	if host == "" {
		host = ExtractHost(destIP)
	}
	if host == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	if etld, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && etld != "" {
		return etld
	}
	return host
}

// Query 在本地 access-YYYYMMDD.log 文件上流式扫描、筛选并按需聚合。
// 单次扫描最多读取 MaxScanBytes（200 MB）或耗时 MaxScanDuration（5 秒），超限时返回已有结果并置 Truncated=true。
func (l *Logger) Query(ctx context.Context, req wire.AccessLogQuery) wire.AccessLogQueryResp {
	if l == nil || l.dir == "" {
		return wire.AccessLogQueryResp{}
	}
	return QueryDir(ctx, l.dir, req, MaxScanBytes, MaxScanDuration)
}

// QueryDir 便于测试注入扫描上限与目录。
func QueryDir(ctx context.Context, dir string, req wire.AccessLogQuery, maxBytes int64, maxDur time.Duration) wire.AccessLogQueryResp {
	if maxBytes <= 0 {
		maxBytes = MaxScanBytes
	}
	if maxDur <= 0 {
		maxDur = MaxScanDuration
	}
	limit := req.Limit
	if limit <= 0 {
		limit = DefaultQueryLimit
	}
	if limit > MaxQueryLimit {
		limit = MaxQueryLimit
	}
	groupBy := strings.ToLower(strings.TrimSpace(req.GroupBy))
	if groupBy == "" {
		groupBy = "none"
	}
	// 约定 UserID == 0 仅在 group_by 为 "day" / "domain" 时表示全部用户；明细查询仍需指定用户。
	if req.UserID == 0 && groupBy == "none" {
		return wire.AccessLogQueryResp{Error: "user_id is required when group_by is none"}
	}
	kw := strings.ToLower(strings.TrimSpace(req.Keyword))

	fileTo := req.To
	if groupBy == "none" && req.Cursor != "" {
		if cTs, _ := parseEntryCursor(req.Cursor); cTs > 0 && (fileTo == 0 || cTs < fileTo) {
			fileTo = cTs
		}
	}
	files, err := listLogFilesDesc(dir, req.From, fileTo)
	if err != nil {
		return wire.AccessLogQueryResp{Error: err.Error()}
	}
	if len(files) == 0 {
		switch groupBy {
		case "domain":
			return wire.AccessLogQueryResp{Domains: []wire.AccessLogDomainAgg{}}
		case "day":
			return wire.AccessLogQueryResp{Days: []wire.AccessLogDayAgg{}}
		default:
			return wire.AccessLogQueryResp{Entries: []wire.AccessLogEntry{}}
		}
	}

	deadline := time.Now().Add(maxDur)
	var bytesRead int64
	truncated := false

	if groupBy == "day" {
		type dayBucket struct {
			count   int64
			up      uint64
			down    uint64
			domains map[string]struct{}
		}
		const maxUniqueDomainsPerDay = 100000
		dayLoc := time.FixedZone("", req.TZOffset)
		buckets := make(map[string]*dayBucket)
		for _, fp := range files {
			if ctx.Err() != nil || time.Now().After(deadline) || bytesRead >= maxBytes {
				truncated = true
				break
			}
			stop := scanLogFile(ctx, fp, &bytesRead, maxBytes, deadline, func(ts int64, rec Record) bool {
				if !matchRecord(rec, ts, req.UserID, req.From, req.To, kw) {
					return true
				}
				day := time.Unix(ts, 0).In(dayLoc).Format("2006-01-02")
				b := buckets[day]
				if b == nil {
					b = &dayBucket{domains: make(map[string]struct{})}
					buckets[day] = b
				}
				b.count++
				b.up += rec.Up
				b.down += rec.Down
				if len(b.domains) < maxUniqueDomainsPerDay {
					dom := ExtractRegDomain(rec.Destination, rec.DestIP)
					if dom != "" {
						b.domains[dom] = struct{}{}
					}
				}
				return true
			})
			if stop {
				truncated = true
				break
			}
		}
		days := make([]wire.AccessLogDayAgg, 0, len(buckets))
		for day, b := range buckets {
			days = append(days, wire.AccessLogDayAgg{
				Day:     day,
				Count:   b.count,
				Up:      b.up,
				Down:    b.down,
				Domains: len(b.domains),
			})
		}
		sort.Slice(days, func(i, j int) bool { return days[i].Day < days[j].Day })
		return wire.AccessLogQueryResp{
			Days:      days,
			Truncated: truncated,
		}
	}

	if groupBy == "domain" {
		const maxUniqueDomains = 100000
		agg := make(map[string]*wire.AccessLogDomainAgg)
		for _, fp := range files {
			if ctx.Err() != nil || time.Now().After(deadline) || bytesRead >= maxBytes {
				truncated = true
				break
			}
			stop := scanLogFile(ctx, fp, &bytesRead, maxBytes, deadline, func(ts int64, rec Record) bool {
				if !matchRecord(rec, ts, req.UserID, req.From, req.To, kw) {
					return true
				}
				dom := ExtractRegDomain(rec.Destination, rec.DestIP)
				if dom == "" {
					dom = "-"
				}
				cur := agg[dom]
				if cur == nil {
					if len(agg) >= maxUniqueDomains {
						truncated = true
						return true
					}
					agg[dom] = &wire.AccessLogDomainAgg{
						Domain: dom,
						Count:  1,
						Up:     rec.Up,
						Down:   rec.Down,
						First:  ts,
						Last:   ts,
					}
				} else {
					cur.Count++
					cur.Up += rec.Up
					cur.Down += rec.Down
					if ts < cur.First {
						cur.First = ts
					}
					if ts > cur.Last {
						cur.Last = ts
					}
				}
				return true
			})
			if stop {
				truncated = true
				break
			}
		}

		all := make([]wire.AccessLogDomainAgg, 0, len(agg))
		for _, v := range agg {
			all = append(all, *v)
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].Last != all[j].Last {
				return all[i].Last > all[j].Last
			}
			if all[i].Count != all[j].Count {
				return all[i].Count > all[j].Count
			}
			return all[i].Domain < all[j].Domain
		})

		offset := 0
		if req.Cursor != "" {
			if v, err := strconv.Atoi(req.Cursor); err == nil && v > 0 {
				offset = v
			}
		}
		if offset >= len(all) {
			return wire.AccessLogQueryResp{
				Domains:   []wire.AccessLogDomainAgg{},
				Truncated: truncated,
			}
		}
		end := offset + limit
		nextCursor := ""
		if end < len(all) {
			nextCursor = strconv.Itoa(end)
		} else {
			end = len(all)
		}
		return wire.AccessLogQueryResp{
			Domains:    all[offset:end],
			Truncated:  truncated,
			NextCursor: nextCursor,
		}
	}

	// group_by == "none"：按时间倒序分页。cursor 格式为 "<unix_sec>" 或 "<unix_sec>:<skip>"。
	// 使用容量有界的 Top-K 最小堆，避免将单日全部匹配行装入内存导致 OOM。
	const maxTopKCap = 100000
	cursorTs, cursorSkip := parseEntryCursor(req.Cursor)
	entries := make([]wire.AccessLogEntry, 0, min(limit, 256))
	hasMore := false

	for _, fp := range files {
		if ctx.Err() != nil || time.Now().After(deadline) || bytesRead >= maxBytes {
			truncated = true
			break
		}
		if cursorSkip < 0 {
			cursorSkip = 0
		}
		rem := limit - len(entries)
		if rem < 0 {
			rem = 0
		}
		var need int
		if cursorSkip >= maxTopKCap || rem >= maxTopKCap-cursorSkip {
			need = maxTopKCap
			truncated = true
		} else {
			need = rem + cursorSkip + 1
			if need > maxTopKCap {
				need = maxTopKCap
				truncated = true
			}
		}
		h := make(entryMinHeap, 0, min(need, 256))
		lineNo := 0
		stop := scanLogFile(ctx, fp, &bytesRead, maxBytes, deadline, func(ts int64, rec Record) bool {
			lineNo++
			if !matchRecord(rec, ts, req.UserID, req.From, req.To, kw) {
				return true
			}
			if cursorTs > 0 && ts > cursorTs {
				return true
			}
			// 若堆已满且当前项不如堆顶（最小项），直接跳过，避免分配和堆操作。
			if len(h) >= need && !entryBetter(ts, lineNo, h[0].entry.Time, h[0].lineNo) {
				return true
			}
			destIP := rec.DestIP
			if destIP == "" {
				if hst := ExtractHost(rec.Destination); hst != "" {
					if a, err := netip.ParseAddr(hst); err == nil {
						destIP = a.Unmap().String()
					}
				}
			}
			item := indexedAccessEntry{
				entry: wire.AccessLogEntry{
					Time:        ts,
					Inbound:     rec.Inbound,
					UserID:      rec.UserID,
					Source:      rec.Source,
					Destination: rec.Destination,
					DestIP:      destIP,
					Network:     rec.Network,
					Up:          rec.Up,
					Down:        rec.Down,
					DurationMs:  rec.DurationMs,
					RuleID:      rec.RuleID,
					Action:      rec.Action,
					Protocol:    rec.Protocol,
				},
				lineNo: lineNo,
			}
			if len(h) < need {
				heap.Push(&h, item)
			} else {
				h[0] = item
				heap.Fix(&h, 0)
			}
			return true
		})
		if stop {
			truncated = true
		}

		// 将 Top-K 堆按 (Time DESC, lineNo DESC) 排序，与原「稳定升序后倒序遍历」顺序完全一致。
		sort.Slice(h, func(i, j int) bool {
			return entryBetter(h[i].entry.Time, h[i].lineNo, h[j].entry.Time, h[j].lineNo)
		})

		for _, item := range h {
			e := item.entry
			if cursorTs > 0 && e.Time == cursorTs && cursorSkip > 0 {
				cursorSkip--
				continue
			}
			if len(entries) < limit {
				entries = append(entries, e)
			} else {
				hasMore = true
				break
			}
		}
		if hasMore || truncated {
			break
		}
	}

	nextCursor := ""
	if hasMore && len(entries) > 0 {
		lastTs := entries[len(entries)-1].Time
		sameCount := 0
		for i := len(entries) - 1; i >= 0 && entries[i].Time == lastTs; i-- {
			sameCount++
		}
		// 如果游标停在同一个时间戳，叠加之前已跳过的条数
		if cursorTs == lastTs {
			_, prevSkip := parseEntryCursor(req.Cursor)
			sameCount += prevSkip
		}
		nextCursor = strconv.FormatInt(lastTs, 10) + ":" + strconv.Itoa(sameCount)
	}

	return wire.AccessLogQueryResp{
		Entries:    entries,
		Truncated:  truncated,
		NextCursor: nextCursor,
	}
}

func parseEntryCursor(raw string) (ts int64, skip int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0
	}
	if parts := strings.SplitN(raw, ":", 2); len(parts) == 2 {
		ts, _ = strconv.ParseInt(parts[0], 10, 64)
		skip, _ = strconv.Atoi(parts[1])
		return ts, max(skip, 0)
	}
	ts, _ = strconv.ParseInt(raw, 10, 64)
	return ts, 0
}

func matchRecord(rec Record, ts int64, userID, from, to int64, kwLower string) bool {
	if userID > 0 && rec.UserID != userID {
		return false
	}
	if from > 0 && ts < from {
		return false
	}
	if to > 0 && ts > to {
		return false
	}
	if kwLower != "" {
		if !strings.Contains(strings.ToLower(rec.Destination), kwLower) &&
			!strings.Contains(strings.ToLower(rec.DestIP), kwLower) &&
			!strings.Contains(strings.ToLower(rec.Inbound), kwLower) {
			return false
		}
	}
	return true
}

func listLogFilesDesc(dir string, from, to int64) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	// 放宽一天边界以避免时区差异导致跨天漏扫
	var fromDate, toDate string
	if from > 0 {
		fromDate = time.Unix(from, 0).Add(-24 * time.Hour).Format(dateFormat)
	}
	if to > 0 {
		toDate = time.Unix(to, 0).Add(24 * time.Hour).Format(dateFormat)
	}

	var matched []string
	for _, ent := range ents {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, fileSuffix) {
			continue
		}
		datePart := strings.TrimSuffix(strings.TrimPrefix(name, filePrefix), fileSuffix)
		if len(datePart) != len(dateFormat) {
			continue
		}
		if fromDate != "" && datePart < fromDate {
			continue
		}
		if toDate != "" && datePart > toDate {
			continue
		}
		matched = append(matched, filepath.Join(dir, name))
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i] > matched[j] })
	return matched, nil
}

// scanLogFile 流式扫描单个 JSONL 文件；若触达字节上限、时间上限或 ctx 取消则返回 true。
func scanLogFile(
	ctx context.Context,
	path string,
	bytesRead *int64,
	maxBytes int64,
	deadline time.Time,
	fn func(ts int64, rec Record) bool,
) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	lines := 0
	for sc.Scan() {
		line := sc.Bytes()
		*bytesRead += int64(len(line) + 1)
		lines++
		if *bytesRead > maxBytes {
			return true
		}
		if lines&255 == 0 {
			if ctx.Err() != nil || time.Now().After(deadline) {
				return true
			}
		}
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		ts, err := time.Parse(time.RFC3339, rec.Time)
		if err != nil {
			continue
		}
		if !fn(ts.Unix(), rec) {
			return false
		}
	}
	return false
}

type indexedAccessEntry struct {
	entry  wire.AccessLogEntry
	lineNo int
}

// entryBetter 定义明细倒序优先级：时间越大越靠前，同秒按文件内行号越大越靠前。
func entryBetter(t1 int64, l1 int, t2 int64, l2 int) bool {
	if t1 != t2 {
		return t1 > t2
	}
	return l1 > l2
}

// entryMinHeap 是保留 Top-K 最大 (Time, lineNo) 的最小堆，堆顶为当前保留集合中最小的项。
type entryMinHeap []indexedAccessEntry

func (h entryMinHeap) Len() int { return len(h) }
func (h entryMinHeap) Less(i, j int) bool {
	return !entryBetter(h[i].entry.Time, h[i].lineNo, h[j].entry.Time, h[j].lineNo)
}
func (h entryMinHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *entryMinHeap) Push(x any)   { *h = append(*h, x.(indexedAccessEntry)) }
func (h *entryMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}
