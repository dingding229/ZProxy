package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	IPListKindCountry = "country"
	IPListKindASN     = "asn"
	IPListKindURL     = "url"

	IPListActionBlock   = "block"
	IPListActionObserve = "observe"

	SettingIPListRevision = "ip_list_revision"

	IPListScopeEmptyErrMsg = "生效服务器已全部删除，名单已停用"
)

// IPListASN 表示 ASN 名单中的单个运营商条目。
type IPListASN struct {
	ASN  uint32 `json:"asn"`
	Name string `json:"name"`
}

// IPList 表示一条 IP 名单记录（IPLIST1）。
type IPList struct {
	ID            int64       `json:"id"`
	Name          string      `json:"name"`
	Kind          string      `json:"kind"` // country | asn | url
	CountryCodes  []string    `json:"country_codes"`
	ASNs          []IPListASN `json:"asns"`
	URL           string      `json:"url"`
	RefreshHours  int         `json:"refresh_hours"`
	Action        string      `json:"action"` // block | observe
	Enabled       bool        `json:"enabled"`
	AllNodes      bool        `json:"all_nodes"`
	NodeIDs       []int64     `json:"node_ids"`
	SHA256        string      `json:"-"` // 内部内容哈希，不暴露给前端
	PrefixCountV4 int         `json:"prefix_count_v4"`
	PrefixCountV6 int         `json:"prefix_count_v6"`
	LastFetchAt   int64       `json:"last_fetch_at"`
	LastSuccessAt int64       `json:"last_success_at"`
	LastError     string      `json:"last_error"`
	HitCount      int64       `json:"hit_count"`
	HitPackets    int64       `json:"hit_packets"`
	LastHitAt     int64       `json:"last_hit_at"`
	CreatedAt     int64       `json:"created_at"`
	UpdatedAt     int64       `json:"updated_at"`
}

// IPListSnapshot 用于 V9D 配置变更历史与回滚。
type IPListSnapshot struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	CountryCodes []string `json:"country_codes"`
	ASNs         []uint32 `json:"asns"`
	URL          string   `json:"url"`
	RefreshHours int      `json:"refresh_hours"`
	Action       string   `json:"action"`
	Enabled      bool     `json:"enabled"`
	AllNodes     bool     `json:"all_nodes"`
	NodeIDs      []int64  `json:"node_ids"`
}

func makeIPListSnapshot(l IPList) IPListSnapshot {
	codes := append([]string(nil), l.CountryCodes...)
	if codes == nil {
		codes = []string{}
	}
	asns := make([]uint32, 0, len(l.ASNs))
	for _, a := range l.ASNs {
		if a.ASN > 0 {
			asns = append(asns, a.ASN)
		}
	}
	nids := append([]int64(nil), l.NodeIDs...)
	if nids == nil {
		nids = []int64{}
	}
	return IPListSnapshot{
		ID:           l.ID,
		Name:         l.Name,
		Kind:         l.Kind,
		CountryCodes: codes,
		ASNs:         asns,
		URL:          l.URL,
		RefreshHours: l.RefreshHours,
		Action:       l.Action,
		Enabled:      l.Enabled,
		AllNodes:     l.AllNodes,
		NodeIDs:      nids,
	}
}

// IPListPatch 描述 PATCH /api/ip-lists/{id} 的可选更新字段。
type IPListPatch struct {
	Name         *string
	CountryCodes *[]string
	ASNs         *[]uint32
	URL          *string
	RefreshHours *int
	Action       *string
	Enabled      *bool
	NodeIDs      *[]int64 // nil = 不改；空切片 = 全部节点；非空 = 指定节点
}

// IPListHitDelta 描述单条名单的增量命中统计。
type IPListHitDelta struct {
	ListID   int64
	Count    int64
	Packets  int64
	LastSeen int64
}

// KnownClientIPUser 用于 preview/lookup 关联已知用户来源 IP。
type KnownClientIPUser struct {
	UserID   int64
	UserName string
	IP       string
}

const ipListCols = `id, name, kind, country_codes_json, asns_json, url, refresh_hours, action, enabled, all_nodes, sha256, prefix_count_v4, prefix_count_v6, last_fetch_at, last_success_at, last_error, hit_count, hit_packets, last_hit_at, created_at, updated_at`

func scanIPList(scan func(...any) error) (IPList, error) {
	var l IPList
	var codesJSON, asnsJSON string
	var enabled, allNodes int
	if err := scan(
		&l.ID, &l.Name, &l.Kind, &codesJSON, &asnsJSON, &l.URL, &l.RefreshHours,
		&l.Action, &enabled, &allNodes, &l.SHA256,
		&l.PrefixCountV4, &l.PrefixCountV6,
		&l.LastFetchAt, &l.LastSuccessAt, &l.LastError,
		&l.HitCount, &l.HitPackets, &l.LastHitAt,
		&l.CreatedAt, &l.UpdatedAt,
	); err != nil {
		return IPList{}, err
	}
	l.Enabled = enabled != 0
	l.AllNodes = allNodes != 0
	l.NodeIDs = []int64{}

	l.CountryCodes = []string{}
	if strings.TrimSpace(codesJSON) != "" {
		_ = json.Unmarshal([]byte(codesJSON), &l.CountryCodes)
		if l.CountryCodes == nil {
			l.CountryCodes = []string{}
		}
	}

	var asnNums []uint32
	if strings.TrimSpace(asnsJSON) != "" {
		_ = json.Unmarshal([]byte(asnsJSON), &asnNums)
	}
	l.ASNs = make([]IPListASN, 0, len(asnNums))
	for _, a := range asnNums {
		if a > 0 {
			l.ASNs = append(l.ASNs, IPListASN{ASN: a})
		}
	}
	return l, nil
}

func normalizeCountryCodes(codes []string) []string {
	if len(codes) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(codes))
	out := make([]string, 0, len(codes))
	for _, c := range codes {
		c = strings.ToUpper(strings.TrimSpace(c))
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			continue
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func normalizeASNList(asns []uint32) []uint32 {
	if len(asns) == 0 {
		return []uint32{}
	}
	seen := make(map[uint32]struct{}, len(asns))
	out := make([]uint32, 0, len(asns))
	for _, a := range asns {
		if a == 0 {
			continue
		}
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func loadIPListNodesTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, listIDs []int64) (map[int64][]int64, error) {
	out := make(map[int64][]int64, len(listIDs))
	if len(listIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(listIDs))
	args := make([]any, len(listIDs))
	for i, id := range listIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := q.QueryContext(ctx,
		`SELECT list_id, node_id FROM ip_list_nodes WHERE list_id IN (`+strings.Join(placeholders, ",")+`) ORDER BY node_id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: load ip_list_nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var lid, nid int64
		if err := rows.Scan(&lid, &nid); err != nil {
			return nil, fmt.Errorf("store: scan ip_list_nodes: %w", err)
		}
		out[lid] = append(out[lid], nid)
	}
	return out, rows.Err()
}

// ListIPLists 返回全部 IP 名单列表（按 id 升序）。
func (s *Store) ListIPLists(ctx context.Context) ([]IPList, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ipListCols+` FROM ip_lists ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list ip_lists: %w", err)
	}
	defer rows.Close()
	items := make([]IPList, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		l, err := scanIPList(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan ip_list: %w", err)
		}
		items = append(items, l)
		ids = append(ids, l.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list ip_lists rows: %w", err)
	}
	nodeMap, err := loadIPListNodesTx(ctx, s.DB, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if !items[i].AllNodes {
			if nids, ok := nodeMap[items[i].ID]; ok {
				items[i].NodeIDs = nids
			}
		}
	}
	return items, nil
}

// GetIPList 按 ID 查询单条 IP 名单。
func (s *Store) GetIPList(ctx context.Context, id int64) (IPList, error) {
	l, err := scanIPList(s.DB.QueryRowContext(ctx,
		`SELECT `+ipListCols+` FROM ip_lists WHERE id = ?`, id,
	).Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return IPList{}, ErrNotFound
		}
		return IPList{}, fmt.Errorf("store: get ip_list %d: %w", id, err)
	}
	if !l.AllNodes {
		nodeMap, err := loadIPListNodesTx(ctx, s.DB, []int64{l.ID})
		if err != nil {
			return IPList{}, err
		}
		if nids, ok := nodeMap[l.ID]; ok {
			l.NodeIDs = nids
		}
	}
	return l, nil
}

// CreateIPList 创建一条 IP 名单并记录配置变更历史。
func (s *Store) CreateIPList(ctx context.Context, l IPList) (IPList, error) {
	l.Name = strings.TrimSpace(l.Name)
	l.CountryCodes = normalizeCountryCodes(l.CountryCodes)
	asnNums := make([]uint32, 0, len(l.ASNs))
	for _, a := range l.ASNs {
		if a.ASN > 0 {
			asnNums = append(asnNums, a.ASN)
		}
	}
	asnNums = normalizeASNList(asnNums)
	l.NodeIDs = dedupSortedNodeIDs(l.NodeIDs)
	l.AllNodes = len(l.NodeIDs) == 0
	if l.Action == "" {
		l.Action = IPListActionBlock
	}
	if l.RefreshHours <= 0 {
		l.RefreshHours = 24
	}

	codesJSON, _ := json.Marshal(l.CountryCodes)
	asnsJSON, _ := json.Marshal(asnNums)
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPList{}, fmt.Errorf("store: begin create ip_list: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO ip_lists (
			name, kind, country_codes_json, asns_json, url, refresh_hours,
			action, enabled, all_nodes, sha256, prefix_count_v4, prefix_count_v6,
			last_fetch_at, last_success_at, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.Name, l.Kind, string(codesJSON), string(asnsJSON), l.URL, l.RefreshHours,
		l.Action, boolToInt(l.Enabled), boolToInt(l.AllNodes),
		l.SHA256, l.PrefixCountV4, l.PrefixCountV6,
		l.LastFetchAt, l.LastSuccessAt, l.LastError, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return IPList{}, fmt.Errorf("store: insert ip_list: %w", ErrConflict)
		}
		return IPList{}, fmt.Errorf("store: insert ip_list: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return IPList{}, fmt.Errorf("store: ip_list last insert id: %w", err)
	}
	for _, nid := range l.NodeIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ip_list_nodes (list_id, node_id) VALUES (?, ?)`, id, nid); err != nil {
			return IPList{}, fmt.Errorf("store: insert ip_list_nodes (%d, %d): %w", id, nid, err)
		}
	}

	l.ID = id
	l.CreatedAt = now
	l.UpdatedAt = now
	l.ASNs = make([]IPListASN, 0, len(asnNums))
	for _, a := range asnNums {
		l.ASNs = append(l.ASNs, IPListASN{ASN: a})
	}

	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_list",
		ObjectID:   strconv.FormatInt(l.ID, 10),
		ObjectName: l.Name,
		Action:     "create",
		After:      makeIPListSnapshot(l),
	}); err != nil {
		return IPList{}, fmt.Errorf("store: record create ip_list history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return IPList{}, fmt.Errorf("store: commit create ip_list: %w", err)
	}
	return l, nil
}

// UpdateIPList 更新一条 IP 名单的可编辑字段，返回更新后的对象、以及内容源配置是否发生变化。
func (s *Store) UpdateIPList(ctx context.Context, id int64, patch IPListPatch) (IPList, bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPList{}, false, fmt.Errorf("store: begin update ip_list %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanIPList(tx.QueryRowContext(ctx, `SELECT `+ipListCols+` FROM ip_lists WHERE id = ?`, id).Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return IPList{}, false, ErrNotFound
		}
		return IPList{}, false, fmt.Errorf("store: load ip_list %d: %w", id, err)
	}
	if !cur.AllNodes {
		nodeMap, err := loadIPListNodesTx(ctx, tx, []int64{cur.ID})
		if err != nil {
			return IPList{}, false, err
		}
		if nids, ok := nodeMap[cur.ID]; ok {
			cur.NodeIDs = nids
		}
	}
	beforeSnap := makeIPListSnapshot(cur)

	next := cur
	contentChanged := false

	if patch.Name != nil {
		next.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.CountryCodes != nil {
		norm := normalizeCountryCodes(*patch.CountryCodes)
		if !stringSliceEqual(next.CountryCodes, norm) {
			next.CountryCodes = norm
			contentChanged = true
		}
	}
	if patch.ASNs != nil {
		norm := normalizeASNList(*patch.ASNs)
		oldNums := make([]uint32, 0, len(next.ASNs))
		for _, a := range next.ASNs {
			oldNums = append(oldNums, a.ASN)
		}
		if !uint32SliceEqual(oldNums, norm) {
			next.ASNs = make([]IPListASN, 0, len(norm))
			for _, a := range norm {
				next.ASNs = append(next.ASNs, IPListASN{ASN: a})
			}
			contentChanged = true
		}
	}
	if patch.URL != nil {
		u := strings.TrimSpace(*patch.URL)
		if next.URL != u {
			next.URL = u
			contentChanged = true
		}
	}
	if patch.RefreshHours != nil {
		next.RefreshHours = *patch.RefreshHours
	}
	if patch.Action != nil {
		next.Action = *patch.Action
	}
	if patch.Enabled != nil {
		next.Enabled = *patch.Enabled
	}
	if patch.NodeIDs != nil {
		next.NodeIDs = dedupSortedNodeIDs(*patch.NodeIDs)
		next.AllNodes = len(next.NodeIDs) == 0
		if next.LastError == IPListScopeEmptyErrMsg {
			next.LastError = ""
		}
	}

	asnNums := make([]uint32, 0, len(next.ASNs))
	for _, a := range next.ASNs {
		asnNums = append(asnNums, a.ASN)
	}
	codesJSON, _ := json.Marshal(next.CountryCodes)
	asnsJSON, _ := json.Marshal(asnNums)
	now := Now()
	next.UpdatedAt = now

	if _, err := tx.ExecContext(ctx,
		`UPDATE ip_lists
		    SET name = ?, country_codes_json = ?, asns_json = ?, url = ?, refresh_hours = ?,
		        action = ?, enabled = ?, all_nodes = ?, last_error = ?, updated_at = ?
		  WHERE id = ?`,
		next.Name, string(codesJSON), string(asnsJSON), next.URL, next.RefreshHours,
		next.Action, boolToInt(next.Enabled), boolToInt(next.AllNodes), next.LastError, now, id,
	); err != nil {
		if isUniqueErr(err) {
			return IPList{}, false, fmt.Errorf("store: update ip_list %d: %w", id, ErrConflict)
		}
		return IPList{}, false, fmt.Errorf("store: update ip_list %d: %w", id, err)
	}

	if patch.NodeIDs != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ip_list_nodes WHERE list_id = ?`, id); err != nil {
			return IPList{}, false, fmt.Errorf("store: clear ip_list_nodes %d: %w", id, err)
		}
		for _, nid := range next.NodeIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO ip_list_nodes (list_id, node_id) VALUES (?, ?)`, id, nid); err != nil {
				return IPList{}, false, fmt.Errorf("store: insert ip_list_nodes (%d, %d): %w", id, nid, err)
			}
		}
	}

	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_list",
		ObjectID:   strconv.FormatInt(next.ID, 10),
		ObjectName: next.Name,
		Action:     "update",
		Before:     beforeSnap,
		After:      makeIPListSnapshot(next),
	}); err != nil {
		return IPList{}, false, fmt.Errorf("store: record update ip_list history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return IPList{}, false, fmt.Errorf("store: commit update ip_list %d: %w", id, err)
	}
	return next, contentChanged, nil
}

// DeleteIPList 删除一条 IP 名单并记录配置变更历史。
func (s *Store) DeleteIPList(ctx context.Context, id int64) (IPList, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPList{}, fmt.Errorf("store: begin delete ip_list %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanIPList(tx.QueryRowContext(ctx, `SELECT `+ipListCols+` FROM ip_lists WHERE id = ?`, id).Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return IPList{}, ErrNotFound
		}
		return IPList{}, fmt.Errorf("store: load ip_list %d for delete: %w", id, err)
	}
	if !cur.AllNodes {
		nodeMap, err := loadIPListNodesTx(ctx, tx, []int64{cur.ID})
		if err != nil {
			return IPList{}, err
		}
		if nids, ok := nodeMap[cur.ID]; ok {
			cur.NodeIDs = nids
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_lists WHERE id = ?`, id); err != nil {
		return IPList{}, fmt.Errorf("store: delete ip_list %d: %w", id, err)
	}

	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_list",
		ObjectID:   strconv.FormatInt(cur.ID, 10),
		ObjectName: cur.Name,
		Action:     "delete",
		Before:     makeIPListSnapshot(cur),
	}); err != nil {
		return IPList{}, fmt.Errorf("store: record delete ip_list history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return IPList{}, fmt.Errorf("store: commit delete ip_list %d: %w", id, err)
	}
	return cur, nil
}

// RestoreIPListSnapshot 按 V9D 历史快照恢复或重建一条 IP 名单。
func (s *Store) RestoreIPListSnapshot(ctx context.Context, snap IPListSnapshot) (IPList, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPList{}, fmt.Errorf("store: begin restore ip_list %d: %w", snap.ID, err)
	}
	defer tx.Rollback()

	codes := normalizeCountryCodes(snap.CountryCodes)
	asns := normalizeASNList(snap.ASNs)
	nids := dedupSortedNodeIDs(snap.NodeIDs)
	// M8：严禁把 all_nodes=false 且 node_ids=[] 的空作用域静默扩大为全节点。
	allNodes := snap.AllNodes
	if allNodes {
		nids = []int64{}
	}
	action := snap.Action
	if action != IPListActionObserve {
		action = IPListActionBlock
	}
	refreshHours := snap.RefreshHours
	if refreshHours < 1 || refreshHours > 168 {
		refreshHours = 24
	}
	codesJSON, _ := json.Marshal(codes)
	asnsJSON, _ := json.Marshal(asns)
	now := Now()

	var before any
	existing, err := scanIPList(tx.QueryRowContext(ctx, `SELECT `+ipListCols+` FROM ip_lists WHERE id = ?`, snap.ID).Scan)
	if err == nil {
		if !existing.AllNodes {
			nm, nerr := loadIPListNodesTx(ctx, tx, []int64{existing.ID})
			if nerr != nil {
				return IPList{}, fmt.Errorf("store: restore load existing ip_list_nodes %d: %w", existing.ID, nerr)
			}
			existing.NodeIDs = nm[existing.ID]
		}
		before = makeIPListSnapshot(existing)
		existingASNs := make([]uint32, 0, len(existing.ASNs))
		for _, a := range existing.ASNs {
			existingASNs = append(existingASNs, a.ASN)
		}
		sourceChanged := existing.Kind != snap.Kind ||
			existing.URL != snap.URL ||
			!slices.Equal(existing.CountryCodes, codes) ||
			!slices.Equal(existingASNs, asns)
		if sourceChanged {
			if _, err := tx.ExecContext(ctx,
				`UPDATE ip_lists
				    SET name = ?, kind = ?, country_codes_json = ?, asns_json = ?, url = ?, refresh_hours = ?,
				        action = ?, enabled = ?, all_nodes = ?, sha256 = '', prefix_count_v4 = 0, prefix_count_v6 = 0, updated_at = ?
				  WHERE id = ?`,
				snap.Name, snap.Kind, string(codesJSON), string(asnsJSON), snap.URL, refreshHours,
				action, boolToInt(snap.Enabled), boolToInt(allNodes), now, snap.ID,
			); err != nil {
				if isUniqueErr(err) {
					return IPList{}, ErrConflict
				}
				return IPList{}, fmt.Errorf("store: restore update ip_list %d: %w", snap.ID, err)
			}
		} else {
			if _, err := tx.ExecContext(ctx,
				`UPDATE ip_lists
				    SET name = ?, kind = ?, country_codes_json = ?, asns_json = ?, url = ?, refresh_hours = ?,
				        action = ?, enabled = ?, all_nodes = ?, updated_at = ?
				  WHERE id = ?`,
				snap.Name, snap.Kind, string(codesJSON), string(asnsJSON), snap.URL, refreshHours,
				action, boolToInt(snap.Enabled), boolToInt(allNodes), now, snap.ID,
			); err != nil {
				if isUniqueErr(err) {
					return IPList{}, ErrConflict
				}
				return IPList{}, fmt.Errorf("store: restore update ip_list %d: %w", snap.ID, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ip_list_nodes WHERE list_id = ?`, snap.ID); err != nil {
			return IPList{}, fmt.Errorf("store: restore clear ip_list_nodes %d: %w", snap.ID, err)
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO ip_lists (
				id, name, kind, country_codes_json, asns_json, url, refresh_hours,
				action, enabled, all_nodes, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			snap.ID, snap.Name, snap.Kind, string(codesJSON), string(asnsJSON), snap.URL, refreshHours,
			action, boolToInt(snap.Enabled), boolToInt(allNodes), now, now,
		); err != nil {
			if isUniqueErr(err) {
				return IPList{}, ErrConflict
			}
			return IPList{}, fmt.Errorf("store: restore insert ip_list %d: %w", snap.ID, err)
		}
	} else {
		return IPList{}, fmt.Errorf("store: restore load ip_list %d: %w", snap.ID, err)
	}

	for _, nid := range nids {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ip_list_nodes (list_id, node_id) VALUES (?, ?)`, snap.ID, nid); err != nil {
			// 仅跳过目标节点已被删除导致的外键错误；其他 DB 错误必须返回（FA-D M6）
			if isForeignKeyErr(err) {
				continue
			}
			return IPList{}, fmt.Errorf("store: restore insert ip_list_nodes (%d,%d): %w", snap.ID, nid, err)
		}
	}

	restored, err := scanIPList(tx.QueryRowContext(ctx, `SELECT `+ipListCols+` FROM ip_lists WHERE id = ?`, snap.ID).Scan)
	if err != nil {
		return IPList{}, fmt.Errorf("store: reload restored ip_list %d: %w", snap.ID, err)
	}
	if !restored.AllNodes {
		nm, nerr := loadIPListNodesTx(ctx, tx, []int64{restored.ID})
		if nerr != nil {
			return IPList{}, fmt.Errorf("store: restore load ip_list_nodes %d: %w", restored.ID, nerr)
		}
		if len(nm[restored.ID]) > 0 {
			restored.NodeIDs = nm[restored.ID]
		} else if restored.Enabled {
			// 历史目标节点均已删除：与 DeleteNode 保持同一不变式，自动停用并写入空作用域提示（FA-D M6）
			if _, err := tx.ExecContext(ctx,
				`UPDATE ip_lists SET enabled = 0, last_error = ?, updated_at = ? WHERE id = ?`,
				IPListScopeEmptyErrMsg, now, restored.ID,
			); err != nil {
				return IPList{}, fmt.Errorf("store: disable empty-scope restored ip_list %d: %w", restored.ID, err)
			}
			restored.Enabled = false
			restored.LastError = IPListScopeEmptyErrMsg
			restored.UpdatedAt = now
		}
	}

	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_list",
		ObjectID:   strconv.FormatInt(restored.ID, 10),
		ObjectName: restored.Name,
		Action:     "rollback",
		Before:     before,
		After:      makeIPListSnapshot(restored),
	}); err != nil {
		return IPList{}, fmt.Errorf("store: record restore ip_list history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return IPList{}, fmt.Errorf("store: commit restore ip_list %d: %w", snap.ID, err)
	}
	return restored, nil
}

// UpdateIPListFetchSuccess 更新名单生成/拉取成功后的内容哈希、条数与时间（不产生配置变更历史）。
func (s *Store) UpdateIPListFetchSuccess(ctx context.Context, id int64, sha string, v4Count, v6Count int, fetchAt int64) error {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE ip_lists
		    SET sha256 = ?, prefix_count_v4 = ?, prefix_count_v6 = ?,
		        last_fetch_at = ?, last_success_at = ?, last_error = ''
		  WHERE id = ?`,
		sha, v4Count, v6Count, fetchAt, fetchAt, id,
	)
	if err != nil {
		return fmt.Errorf("store: update ip_list fetch success %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: count updated ip_list %d rows: %w", id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateIPListFetchError 记录名单拉取/生成失败信息，保留旧 sha256 与条数不变（不产生配置变更历史）。
func (s *Store) UpdateIPListFetchError(ctx context.Context, id int64, fetchAt int64, lastErr string) error {
	lastErr = truncateUTF8(lastErr, 500)
	_, err := s.DB.ExecContext(ctx,
		`UPDATE ip_lists SET last_fetch_at = ?, last_error = ? WHERE id = ?`,
		fetchAt, lastErr, id,
	)
	if err != nil {
		return fmt.Errorf("store: update ip_list fetch error %d: %w", id, err)
	}
	return nil
}

// AddIPListHitsBatch 批量累加名单命中次数与丢包数（不产生配置变更历史）。
func (s *Store) AddIPListHitsBatch(ctx context.Context, deltas []IPListHitDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	merged := make(map[int64]IPListHitDelta, len(deltas))
	for _, d := range deltas {
		if d.ListID <= 0 || (d.Count <= 0 && d.Packets <= 0) {
			continue
		}
		cur := merged[d.ListID]
		cur.ListID = d.ListID
		if d.Count > 0 {
			cur.Count += d.Count
		}
		if d.Packets > 0 {
			cur.Packets += d.Packets
		}
		if d.LastSeen > cur.LastSeen {
			cur.LastSeen = d.LastSeen
		}
		merged[d.ListID] = cur
	}
	if len(merged) == 0 {
		return nil
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin add ip_list hits: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx,
		`UPDATE ip_lists
		    SET hit_count = hit_count + ?,
		        hit_packets = hit_packets + ?,
		        last_hit_at = CASE WHEN ? > last_hit_at THEN ? ELSE last_hit_at END
		  WHERE id = ?`,
	)
	if err != nil {
		return fmt.Errorf("store: prepare add ip_list hits: %w", err)
	}
	defer stmt.Close()

	for _, d := range merged {
		if _, err := stmt.ExecContext(ctx, d.Count, d.Packets, d.LastSeen, d.LastSeen, d.ListID); err != nil {
			return fmt.Errorf("store: add ip_list hits %d: %w", d.ListID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit add ip_list hits: %w", err)
	}
	return nil
}

// ListActiveIPListsForNode 返回某节点当前应生效（enabled=1 且已有 sha256）的全部名单，按 id 升序。
func (s *Store) ListActiveIPListsForNode(ctx context.Context, nodeID int64) ([]IPList, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+ipListCols+`
		   FROM ip_lists
		  WHERE enabled = 1
		    AND sha256 <> ''
		    AND (
		        all_nodes = 1
		        OR EXISTS (
		            SELECT 1 FROM ip_list_nodes ln
		             WHERE ln.list_id = ip_lists.id AND ln.node_id = ?
		        )
		    )
		  ORDER BY id ASC`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list active ip_lists for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make([]IPList, 0)
	for rows.Next() {
		l, err := scanIPList(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan active ip_list: %w", err)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListDistinctIPListSHAs 返回所有名单当前引用的非空 sha256 集合，供文件 GC 使用。
func (s *Store) ListDistinctIPListSHAs(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT sha256 FROM ip_lists WHERE sha256 <> ''`)
	if err != nil {
		return nil, fmt.Errorf("store: list distinct ip_list shas: %w", err)
	}
	defer rows.Close()
	out := make(map[string]struct{})
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		if sha != "" {
			out[sha] = struct{}{}
		}
	}
	return out, rows.Err()
}

// ListIPListIDsBySHA 返回当前使用指定 sha256 的名单 ID 列表（用于损坏文件触发重建）。
func (s *Store) ListIPListIDsBySHA(ctx context.Context, sha string) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM ip_lists WHERE sha256 = ? ORDER BY id ASC`, sha)
	if err != nil {
		return nil, fmt.Errorf("store: list ip_list ids by sha: %w", err)
	}
	defer rows.Close()
	out := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// LoadIPListRevision 读取持久化在 settings 中的最近下发版本号。
func (s *Store) LoadIPListRevision(ctx context.Context) (int64, error) {
	var raw string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingIPListRevision).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, fmt.Errorf("store: load ip_list_revision: %w", err)
	}
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, nil
	}
	return v, nil
}

// SaveIPListRevision 持久化单调递增的名单版本号（按数值只增不减，防止并发写入反序导致水位倒退，L08）。
func (s *Store) SaveIPListRevision(ctx context.Context, rev int64) error {
	if s == nil || rev <= 0 {
		return nil
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = CASE
		   WHEN CAST(excluded.value AS INTEGER) > CAST(settings.value AS INTEGER) THEN excluded.value
		   ELSE settings.value
		 END`,
		SettingIPListRevision, strconv.FormatInt(rev, 10),
	)
	if err != nil {
		return fmt.Errorf("store: save ip_list_revision: %w", err)
	}
	s.onSettingWritten(SettingIPListRevision)
	return nil
}

// ListKnownClientIPsSince 返回 sinceUnix 之后活跃过的已知用户来源 IP（最多 50000 条防内存峰值，FA-D L5），供名单预览匹配影响用户。
func (s *Store) ListKnownClientIPsSince(ctx context.Context, sinceUnix int64) ([]KnownClientIPUser, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT k.user_id, COALESCE(u.name, ''), k.ip
		   FROM known_client_ips k
		   LEFT JOIN users u ON u.id = k.user_id
		  WHERE k.last_seen >= ?
		  ORDER BY k.last_seen DESC
		  LIMIT 50000`,
		sinceUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list known_client_ips since %d: %w", sinceUnix, err)
	}
	defer rows.Close()
	out := make([]KnownClientIPUser, 0)
	for rows.Next() {
		var item KnownClientIPUser
		if err := rows.Scan(&item.UserID, &item.UserName, &item.IP); err != nil {
			return nil, fmt.Errorf("store: scan known_client_ip user: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListKnownUsersByIPSince 按归一化 IP 与时间窗口直接由 SQLite 过滤关联用户，避免全量拉入内存（L5）。
func (s *Store) ListKnownUsersByIPSince(ctx context.Context, normIP string, sinceUnix int64) ([]KnownClientIPUser, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT DISTINCT k.user_id, COALESCE(u.name, ''), k.ip
		   FROM known_client_ips k
		   LEFT JOIN users u ON u.id = k.user_id
		  WHERE k.ip = ? AND k.last_seen >= ?
		  ORDER BY k.user_id ASC
		  LIMIT 200`,
		normIP, sinceUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list known users by ip %q since %d: %w", normIP, sinceUnix, err)
	}
	defer rows.Close()
	out := make([]KnownClientIPUser, 0)
	for rows.Next() {
		var item KnownClientIPUser
		if err := rows.Scan(&item.UserID, &item.UserName, &item.IP); err != nil {
			return nil, fmt.Errorf("store: scan known_client_ip user: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListAllActiveIPBlocks 返回全局所有已启用且未到期的单条屏蔽记录，供 /api/ip-blocks/lookup 匹配。
func (s *Store) ListAllActiveIPBlocks(ctx context.Context, now int64) ([]IPBlock, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+ipBlockCols+`
		   FROM ip_blocks
		  WHERE enabled = 1 AND (expires_at = 0 OR expires_at > ?)
		  ORDER BY id DESC`,
		now,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list all active ip_blocks: %w", err)
	}
	defer rows.Close()
	items := make([]IPBlock, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		b, err := scanIPBlock(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan active ip_block: %w", err)
		}
		items = append(items, b)
		ids = append(ids, b.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, s.DB, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if nids, ok := nodeMap[items[i].ID]; ok {
			items[i].NodeIDs = nids
		}
	}
	return items, nil
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func uint32SliceEqual(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
