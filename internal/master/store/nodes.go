package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type Node struct {
	ID               int64
	Name             string
	Address          string
	RelayAddress     string
	CountryCode      string
	TokenHash        string `json:"-"`
	TokenEnc         string `json:"-"`
	ReportedIPv4     string
	ReportedIPv6     string
	ReportedIPAt     int64
	Enabled          bool
	Revision         int64
	AppliedRev       int64
	AgentVersion     string
	SysInfoJSON      string
	LastSeenAt       int64
	LastTrafficSeq   int64
	Sort             int
	RouteSetID       *int64
	CapabilitiesJSON string
	QuotaBytes       int64
	QuotaResetDay    int
	QuotaMode        string
	QuotaCalibBytes  int64
	QuotaAction      string
	QuotaExceeded    bool
	QuotaWarned80    bool
	QuotaWarned100   bool
	QuotaPeriodStart int64
	RenewPrice       string
	RenewAt          int64
	LastNetRx        int64
	LastNetTx        int64
	LastNetAt        int64
	CreatedAt        int64
	UpdatedAt        int64
}

const nodeColumns = `id, name, address, relay_address, country_code, token_hash, token_enc, reported_ipv4, reported_ipv6, reported_ip_at, enabled, revision, applied_rev,
	agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, route_set_id, capabilities_json,
	quota_bytes, quota_reset_day, quota_mode, quota_calib_bytes, quota_action, quota_exceeded,
	quota_warned_80, quota_warned_100, quota_period_start, renew_price, renew_at,
	last_net_rx, last_net_tx, last_net_at, created_at, updated_at`

func scanNode(scan func(dest ...any) error) (Node, error) {
	var n Node
	var enabled, qExceeded, qWarn80, qWarn100 int
	var routeSetID sql.NullInt64
	err := scan(
		&n.ID, &n.Name, &n.Address, &n.RelayAddress, &n.CountryCode, &n.TokenHash, &n.TokenEnc, &n.ReportedIPv4, &n.ReportedIPv6, &n.ReportedIPAt, &enabled, &n.Revision, &n.AppliedRev,
		&n.AgentVersion, &n.SysInfoJSON, &n.LastSeenAt, &n.LastTrafficSeq, &n.Sort, &routeSetID, &n.CapabilitiesJSON,
		&n.QuotaBytes, &n.QuotaResetDay, &n.QuotaMode, &n.QuotaCalibBytes, &n.QuotaAction, &qExceeded,
		&qWarn80, &qWarn100, &n.QuotaPeriodStart, &n.RenewPrice, &n.RenewAt,
		&n.LastNetRx, &n.LastNetTx, &n.LastNetAt, &n.CreatedAt, &n.UpdatedAt,
	)
	if err != nil {
		return Node{}, err
	}
	n.Enabled = enabled != 0
	n.QuotaExceeded = qExceeded != 0
	n.QuotaWarned80 = qWarn80 != 0
	n.QuotaWarned100 = qWarn100 != 0
	if n.QuotaResetDay < 1 || n.QuotaResetDay > 31 {
		n.QuotaResetDay = 1
	}
	if n.QuotaMode == "" {
		n.QuotaMode = QuotaModeBoth
	}
	if n.QuotaAction == "" {
		n.QuotaAction = QuotaActionNone
	}
	if routeSetID.Valid {
		v := routeSetID.Int64
		n.RouteSetID = &v
	}
	if n.CapabilitiesJSON == "" {
		n.CapabilitiesJSON = "[]"
	}
	return n, nil
}

// NodeListExtra 汇总 GET /api/nodes 列表所需的单节点聚合元数据，避免 4 次独立查库。
type NodeListExtra struct {
	ForwardCount int
	UpgradeState string
	PortGuard    string
	WarpCount    int
}

// ListNodeListExtras 单次查询返回全部节点的转发数、最新升级状态、端口防护落盘状态及 WARP 账号数。
func (s *Store) ListNodeListExtras(ctx context.Context) (map[int64]NodeListExtra, bool, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT n.id,
		       (SELECT COUNT(*) FROM forwards f WHERE f.node_id = n.id) AS forward_count,
		       COALESCE((SELECT a.state FROM agent_upgrades a WHERE a.node_id = n.id ORDER BY a.id DESC LIMIT 1), '') AS upgrade_state,
		       COALESCE((SELECT pg.last_state FROM node_port_guard pg WHERE pg.node_id = n.id), '') AS pg_state,
		       (SELECT COUNT(*) FROM warp_accounts w WHERE w.node_id = n.id) AS warp_count
		  FROM nodes n`)
	if err != nil {
		return nil, false, fmt.Errorf("store: list node list extras: %w", err)
	}
	defer rows.Close()

	out := make(map[int64]NodeListExtra)
	anyWarp := false
	for rows.Next() {
		var nid int64
		var ex NodeListExtra
		if err := rows.Scan(&nid, &ex.ForwardCount, &ex.UpgradeState, &ex.PortGuard, &ex.WarpCount); err != nil {
			return nil, false, fmt.Errorf("store: scan node list extras: %w", err)
		}
		if ex.WarpCount > 0 {
			anyWarp = true
		}
		out[nid] = ex
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, anyWarp, nil
}

func (s *Store) CreateNode(ctx context.Context, name, address, tokenHash string) (Node, error) {
	return s.CreateNodeWithTokenEnc(ctx, name, address, tokenHash, "")
}

func (s *Store) CreateNodeWithTokenEnc(ctx context.Context, name, address, tokenHash, tokenEnc string) (Node, error) {
	return s.CreateNodeWithRegion(ctx, name, address, "", tokenHash, tokenEnc)
}

func (s *Store) CreateNodeWithRegion(ctx context.Context, name, address, countryCode, tokenHash, tokenEnc string) (Node, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, fmt.Errorf("store: begin create node %q: %w", name, err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO nodes (name, address, country_code, token_hash, token_enc, enabled, revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 1, 0, 0, '', '{}', 0, 0, 0, ?, ?)`,
		name, address, countryCode, tokenHash, tokenEnc, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Node{}, fmt.Errorf("store: create node %q: %w", name, ErrConflict)
		}
		return Node{}, fmt.Errorf("store: create node %q: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Node{}, fmt.Errorf("store: create node last insert id: %w", err)
	}
	created, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeNodeSnapshot(created),
	}); herr != nil {
		return Node{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Node{}, fmt.Errorf("store: commit create node %q: %w", name, err)
	}
	return created, nil
}

// CreateNodeFull 在单事务内按完整配置创建节点并记录一条完整 config_history（M12 历史回滚重建）。
func (s *Store) CreateNodeFull(
	ctx context.Context,
	name, address, relayAddress, countryCode, tokenHash, tokenEnc string,
	enabled bool,
	sortOrder int,
	routeSetID *int64,
	quota NodeQuotaConfig,
) (Node, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, fmt.Errorf("store: begin create node full %q: %w", name, err)
	}
	defer tx.Rollback()

	now := Now()
	qResetDay := quota.QuotaResetDay
	if qResetDay < 1 || qResetDay > 31 {
		qResetDay = 1
	}
	qMode := quota.QuotaMode
	if qMode == "" {
		qMode = QuotaModeBoth
	}
	qAction := quota.QuotaAction
	if qAction == "" {
		qAction = QuotaActionNone
	}
	var rsVal any
	if routeSetID != nil && *routeSetID > 0 {
		rsVal = *routeSetID
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO nodes (
			name, address, relay_address, country_code, token_hash, token_enc, enabled,
			revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq,
			sort, route_set_id,
			quota_bytes, quota_reset_day, quota_mode, quota_calib_bytes, quota_action,
			renew_price, renew_at,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, '', '{}', 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		name, address, relayAddress, countryCode, tokenHash, tokenEnc, boolToInt(enabled),
		sortOrder, rsVal,
		quota.QuotaBytes, qResetDay, qMode, quota.QuotaCalibBytes, qAction,
		quota.RenewPrice, quota.RenewAt,
		now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Node{}, fmt.Errorf("store: create node %q: %w", name, ErrConflict)
		}
		return Node{}, fmt.Errorf("store: create node full %q: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Node{}, fmt.Errorf("store: create node full last insert id: %w", err)
	}
	created, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeNodeSnapshot(created),
	}); herr != nil {
		return Node{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Node{}, fmt.Errorf("store: commit create node full %q: %w", name, err)
	}
	return created, nil
}

func (s *Store) GetNode(ctx context.Context, id int64) (Node, error) {
	n, err := scanNode(s.DB.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: get node %d: %w", id, err)
	}
	return n, nil
}

func (s *Store) GetNodeByTokenHash(ctx context.Context, tokenHash string) (Node, error) {
	n, err := scanNode(s.DB.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE token_hash = ?`, tokenHash).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: get node by token: %w", err)
	}
	return n, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+nodeColumns+` FROM nodes ORDER BY sort ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan node: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list nodes rows: %w", err)
	}
	return out, nil
}

func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	_, err := s.DeleteNodeWithAffected(ctx, id)
	return err
}

// DeleteNodeWithAffected 在单事务内删除节点，递归收集因外键级联删除而受影响的跨节点中转节点，
// 同事务递增这些中转节点的 revision 并返回其节点 ID 列表，供上层触发配置推送（B-M11）。
func (s *Store) DeleteNodeWithAffected(ctx context.Context, id int64) ([]int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin delete node %d: %w", id, err)
	}
	defer tx.Rollback()

	oldNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return nil, err
	}

	// 删除前递归收集指向本节点入站或经本节点中转的跨节点转发，以便同事务递增受影响中转节点的 revision。
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE chain(id, node_id) AS (
		    SELECT f.id, f.node_id
		      FROM forwards f
		     WHERE f.kind = 'relay'
		       AND (f.relay_inbound_id IN (SELECT id FROM inbounds WHERE node_id = ?)
		            OR f.relay_forward_id IN (SELECT id FROM forwards WHERE node_id = ?))
		    UNION
		    SELECT f.id, f.node_id
		      FROM forwards f
		      JOIN chain c ON f.relay_forward_id = c.id
		 )
		 SELECT DISTINCT node_id FROM chain WHERE node_id != ? ORDER BY node_id ASC`,
		id, id, id,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query affected relay nodes before delete node %d: %w", id, err)
	}
	var affectedNodes []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan affected relay node id: %w", err)
		}
		affectedNodes = append(affectedNodes, nid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate affected relay nodes: %w", err)
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("store: delete node %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("store: delete node rows affected: %w", err)
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	now := Now()
	if len(affectedNodes) > 0 {
		if _, err := bumpNodesRevisionTx(ctx, tx, affectedNodes, now); err != nil {
			return nil, err
		}
	}
	// 节点删除导致限定节点的名单/屏蔽范围变空时，自动停用，避免后续被误当成「全部节点」
	if _, err := tx.ExecContext(ctx,
		`UPDATE ip_lists
		    SET enabled = 0, last_error = ?, updated_at = ?
		  WHERE all_nodes = 0
		    AND NOT EXISTS (SELECT 1 FROM ip_list_nodes ln WHERE ln.list_id = ip_lists.id)`,
		IPListScopeEmptyErrMsg, now,
	); err != nil {
		return nil, fmt.Errorf("store: disable orphaned ip_lists after delete node %d: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE ip_blocks
		    SET enabled = 0, updated_at = ?
		  WHERE all_nodes = 0
		    AND NOT EXISTS (SELECT 1 FROM ip_block_nodes bn WHERE bn.block_id = ip_blocks.id)`,
		now,
	); err != nil {
		return nil, fmt.Errorf("store: disable orphaned ip_blocks after delete node %d: %w", id, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldNode.Name,
		Action:     HistoryActionDelete,
		Before:     makeNodeSnapshot(oldNode),
	}); herr != nil {
		return nil, herr
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit delete node %d: %w", id, err)
	}
	return affectedNodes, nil
}

func (s *Store) UpdateNodeHello(ctx context.Context, id int64, agentVersion, sysInfoJSON string, seenAt int64) error {
	if sysInfoJSON == "" {
		sysInfoJSON = "{}"
	}
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET agent_version = ?, sysinfo_json = ?, last_seen_at = ?, updated_at = ? WHERE id = ?`,
		agentVersion, sysInfoJSON, seenAt, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node hello %d: %w", id, err)
	}
	return nil
}

// NodeOfflineCheckInfo 是节点离线巡检所需的轻量投影（避免每 15 秒反序列化 sysinfo_json）。
type NodeOfflineCheckInfo struct {
	ID         int64
	Name       string
	Enabled    bool
	LastSeenAt int64
}

// ListNodeOfflineCheckInfo 仅查询节点离线巡检所需的 4 个轻量列。
func (s *Store) ListNodeOfflineCheckInfo(ctx context.Context) ([]NodeOfflineCheckInfo, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, enabled, last_seen_at FROM nodes ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list node offline check info: %w", err)
	}
	defer rows.Close()
	out := make([]NodeOfflineCheckInfo, 0, 16)
	for rows.Next() {
		var n NodeOfflineCheckInfo
		var en int
		if err := rows.Scan(&n.ID, &n.Name, &en, &n.LastSeenAt); err != nil {
			return nil, fmt.Errorf("store: scan node offline check info: %w", err)
		}
		n.Enabled = en != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNodeLastSeen(ctx context.Context, id int64, seenAt int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET last_seen_at = ? WHERE id = ?`,
		seenAt, id,
	)
	if err != nil {
		return fmt.Errorf("store: update node last_seen %d: %w", id, err)
	}
	return nil
}

func (s *Store) UpdateNodeAppliedRev(ctx context.Context, id int64, appliedRev int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET applied_rev = ?, updated_at = ? WHERE id = ?`,
		appliedRev, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node applied_rev %d: %w", id, err)
	}
	return nil
}

// BumpNodeRevision 递增单个节点的期望配置版本，入站变更时调用。
func (s *Store) BumpNodeRevision(ctx context.Context, id int64) (int64, error) {
	var rev int64
	err := s.DB.QueryRowContext(ctx,
		`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ? RETURNING revision`,
		Now(), id,
	).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: bump node revision %d: %w", id, err)
	}
	return rev, nil
}

// BumpNodesRevision 批量递增指定节点的期望配置版本，返回实际存在并被更新的节点 ID 列表。
func (s *Store) BumpNodesRevision(ctx context.Context, ids []int64) ([]int64, error) {
	return bumpNodesRevisionTx(ctx, s.DB, ids, Now())
}

func bumpNodesRevisionTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, ids []int64, now int64) ([]int64, error) {
	uniq := dedupPositiveIDs(ids)
	if len(uniq) == 0 {
		return nil, nil
	}
	bumped := make([]int64, 0, len(uniq))
	const chunkSize = 500
	for start := 0; start < len(uniq); start += chunkSize {
		end := start + chunkSize
		if end > len(uniq) {
			end = len(uniq)
		}
		chunk := uniq[start:end]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, now)
		args = append(args, int64Args(chunk)...)
		rows, err := q.QueryContext(ctx,
			`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id IN (`+sqlPlaceholders(len(chunk))+`) RETURNING id`,
			args...,
		)
		if err != nil {
			return bumped, fmt.Errorf("store: bump nodes revision: %w", err)
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return bumped, fmt.Errorf("store: scan bumped node id: %w", err)
			}
			bumped = append(bumped, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return bumped, fmt.Errorf("store: iterate bumped node ids: %w", err)
		}
		rows.Close()
	}
	return bumped, nil
}

// BumpAllNodesRevision 递增所有节点的期望配置版本，用户变更时调用。
func (s *Store) BumpAllNodesRevision(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET revision = revision + 1, updated_at = ?`,
		Now(),
	); err != nil {
		return fmt.Errorf("store: bump all nodes revision: %w", err)
	}
	return nil
}

// UpdateNodeToken 同时更新节点令牌哈希与加密令牌。
func (s *Store) UpdateNodeToken(ctx context.Context, id int64, tokenHash, tokenEnc string) error {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET token_hash = ?, token_enc = ?, updated_at = ? WHERE id = ?`,
		tokenHash, tokenEnc, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node token %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update node token rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// BackfillNodeTokenEnc 仅当 token_enc 为空时回填加密令牌（兼容老节点首次重连）。
func (s *Store) BackfillNodeTokenEnc(ctx context.Context, id int64, tokenEnc string) error {
	if tokenEnc == "" {
		return nil
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET token_enc = ? WHERE id = ? AND token_enc = ''`,
		tokenEnc, id,
	); err != nil {
		return fmt.Errorf("store: backfill node token_enc %d: %w", id, err)
	}
	return nil
}

// UpdateNodeReportedIP 更新 Agent 上报的公网 IPv4 / IPv6 与上报时间。
func (s *Store) UpdateNodeReportedIP(ctx context.Context, id int64, ipv4, ipv6 string, reportedAt int64) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET reported_ipv4 = ?, reported_ipv6 = ?, reported_ip_at = ?, updated_at = ? WHERE id = ?`,
		ipv4, ipv6, reportedAt, Now(), id,
	); err != nil {
		return fmt.Errorf("store: update node reported ip %d: %w", id, err)
	}
	return nil
}

// AutoFillNodeAddress 将节点地址设为 Agent 上报的公网地址（调用方已判断当前地址为空或非法）。
func (s *Store) AutoFillNodeAddress(ctx context.Context, id int64, address string) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET address = ?, updated_at = ? WHERE id = ?`,
		address, Now(), id,
	); err != nil {
		return fmt.Errorf("store: auto-fill node address %d: %w", id, err)
	}
	return nil
}

// IsValidNodeAddress 校验节点地址是否为合法 RFC 1123 主机名（允许单标签，如 Docker 服务名）、IPv4 或 IPv6。
func IsValidNodeAddress(addr string) bool {
	if addr == "" || len(addr) > 255 {
		return false
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Zone() == ""
	}
	if len(addr) > 253 {
		return false
	}
	labels := strings.Split(addr, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && (c != '-' || i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}
