package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/wire"
)

type Node struct {
	ID               int64
	Name             string
	Address          string
	RelayAddress     string
	EgressIPs        string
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
	LocalAddrsJSON   string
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

const nodeColumns = `id, name, address, relay_address, egress_ips, country_code, token_hash, token_enc, reported_ipv4, reported_ipv6, reported_ip_at, enabled, revision, applied_rev,
	agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, route_set_id, capabilities_json, local_addrs_json,
	quota_bytes, quota_reset_day, quota_mode, quota_calib_bytes, quota_action, quota_exceeded,
	quota_warned_80, quota_warned_100, quota_period_start, renew_price, renew_at,
	last_net_rx, last_net_tx, last_net_at, created_at, updated_at`

func scanNode(scan func(dest ...any) error) (Node, error) {
	var n Node
	var enabled, qExceeded, qWarn80, qWarn100 int
	var routeSetID sql.NullInt64
	err := scan(
		&n.ID, &n.Name, &n.Address, &n.RelayAddress, &n.EgressIPs, &n.CountryCode, &n.TokenHash, &n.TokenEnc, &n.ReportedIPv4, &n.ReportedIPv6, &n.ReportedIPAt, &enabled, &n.Revision, &n.AppliedRev,
		&n.AgentVersion, &n.SysInfoJSON, &n.LastSeenAt, &n.LastTrafficSeq, &n.Sort, &routeSetID, &n.CapabilitiesJSON, &n.LocalAddrsJSON,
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
	if n.LocalAddrsJSON == "" {
		n.LocalAddrsJSON = "[]"
	}
	return n, nil
}

// NodeListExtra 汇总 GET /api/nodes 列表所需的单节点聚合元数据，避免 4 次独立查库。
type NodeListExtra struct {
	ForwardCount         int
	UpgradeState         string
	UpgradeTargetVersion string
	UpgradeID            int64
	PortGuard            string
	WarpCount            int
	SnellInboundCount    int
}

// ListNodeListExtras 单次查询返回全部节点的转发数、最新升级状态、端口防护落盘状态、WARP 账号数及启用的 Snell 入站数。
func (s *Store) ListNodeListExtras(ctx context.Context) (map[int64]NodeListExtra, bool, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT n.id,
		       (SELECT COUNT(*) FROM forwards f WHERE f.node_id = n.id) AS forward_count,
		       COALESCE(u.state, ''), COALESCE(u.target_version, ''), COALESCE(u.id, 0),
		       COALESCE((SELECT pg.last_state FROM node_port_guard pg WHERE pg.node_id = n.id), '') AS pg_state,
		       (SELECT COUNT(*) FROM warp_accounts w WHERE w.node_id = n.id) AS warp_count,
		       (SELECT COUNT(*) FROM inbounds i WHERE i.node_id = n.id AND i.protocol = 'snell' AND i.enabled = 1) AS snell_inbound_count
		  FROM nodes n
		  LEFT JOIN agent_upgrades u ON u.id = (
		      SELECT a.id FROM agent_upgrades a WHERE a.node_id = n.id ORDER BY a.id DESC LIMIT 1
		  )`)
	if err != nil {
		return nil, false, fmt.Errorf("store: list node list extras: %w", err)
	}
	defer rows.Close()

	out := make(map[int64]NodeListExtra)
	anyWarp := false
	for rows.Next() {
		var nid int64
		var ex NodeListExtra
		if err := rows.Scan(&nid, &ex.ForwardCount, &ex.UpgradeState, &ex.UpgradeTargetVersion, &ex.UpgradeID, &ex.PortGuard, &ex.WarpCount, &ex.SnellInboundCount); err != nil {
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

// CountEnabledSnellInboundsByNode 返回指定服务器当前启用的 Snell 入站数量。
func (s *Store) CountEnabledSnellInboundsByNode(ctx context.Context, nodeID int64) (int, error) {
	var cnt int
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM inbounds WHERE node_id = ? AND protocol = 'snell' AND enabled = 1`,
		nodeID,
	).Scan(&cnt); err != nil {
		return 0, fmt.Errorf("store: count enabled snell inbounds for node %d: %w", nodeID, err)
	}
	return cnt, nil
}

func (s *Store) CreateNode(ctx context.Context, name, address, tokenHash string) (Node, error) {
	return s.CreateNodeWithTokenEnc(ctx, name, address, tokenHash, "")
}

func (s *Store) CreateNodeWithTokenEnc(ctx context.Context, name, address, tokenHash, tokenEnc string) (Node, error) {
	return s.CreateNodeWithRegion(ctx, name, address, "", tokenHash, tokenEnc)
}

func (s *Store) CreateNodeWithRegion(ctx context.Context, name, address, countryCode, tokenHash, tokenEnc string) (Node, error) {
	return s.CreateNodeWithRegionAndEgress(ctx, name, address, "", countryCode, tokenHash, tokenEnc)
}

func (s *Store) CreateNodeWithRegionAndEgress(ctx context.Context, name, address, egressIPs, countryCode, tokenHash, tokenEnc string) (Node, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, fmt.Errorf("store: begin create node %q: %w", name, err)
	}
	defer tx.Rollback()

	now := Now()
	var nextSort int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort), 0) + 1 FROM nodes`).Scan(&nextSort); err != nil {
		return Node{}, fmt.Errorf("store: next node sort: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO nodes (name, address, egress_ips, country_code, token_hash, token_enc, enabled, revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 1, 0, 0, '', '{}', 0, 0, ?, ?, ?)`,
		name, address, egressIPs, countryCode, tokenHash, tokenEnc, nextSort, now, now,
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

// CreateNodeAtomicParams 描述在单事务内原子创建节点（含可选配额初始化、配置历史与审计日志）的输入参数。
type CreateNodeAtomicParams struct {
	Name        string
	Address     string
	EgressIPs   string
	CountryCode string
	TokenHash   string
	TokenEnc    string
	Quota       *NodeQuotaConfig
	Location    *time.Location
	AuditActor  string
	AuditIP     string
}

// CreateNodeAtomic 在单个 SQLite 写事务内完成节点创建、可选配额初始化与评估、配置历史记录和审计日志写入，
// 避免拆分为多次写事务排队等锁或留下半完成节点。
func (s *Store) CreateNodeAtomic(ctx context.Context, p CreateNodeAtomicParams) (Node, error) {
	qResetDay := 1
	qMode := QuotaModeBoth
	qAction := QuotaActionNone
	var (
		qBytes     int64
		qCalib     int64
		renewPrice string
		renewAt    int64
	)
	if p.Quota != nil {
		cfg := *p.Quota
		if cfg.QuotaResetDay < 1 || cfg.QuotaResetDay > 31 {
			cfg.QuotaResetDay = 1
		}
		if !ValidQuotaMode(cfg.QuotaMode) {
			cfg.QuotaMode = QuotaModeBoth
		}
		if !ValidQuotaAction(cfg.QuotaAction) {
			cfg.QuotaAction = QuotaActionNone
		}
		if cfg.QuotaBytes < 0 {
			cfg.QuotaBytes = 0
		} else if cfg.QuotaBytes > MaxPlanTrafficBytes {
			return Node{}, fmt.Errorf("%w: quota_bytes exceeds 1 EiB", ErrLimitExceeded)
		}
		if cfg.QuotaCalibBytes < -MaxPlanTrafficBytes || cfg.QuotaCalibBytes > MaxPlanTrafficBytes {
			return Node{}, fmt.Errorf("%w: quota_calib_bytes out of range", ErrLimitExceeded)
		}
		if cfg.RenewAt < 0 {
			cfg.RenewAt = 0
		}
		qBytes = cfg.QuotaBytes
		qResetDay = cfg.QuotaResetDay
		qMode = cfg.QuotaMode
		qCalib = cfg.QuotaCalibBytes
		qAction = cfg.QuotaAction
		renewPrice = cfg.RenewPrice
		renewAt = cfg.RenewAt
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, fmt.Errorf("store: begin create node atomic %q: %w", p.Name, err)
	}
	defer tx.Rollback()

	now := Now()
	var (
		qPeriodStart int64
		qWarn80      int
		qWarn100     int
		qExceeded    int
		curUsed      int64
		pEndUnix     int64
	)
	if p.Quota != nil {
		pStart, pEnd := QuotaPeriodBounds(time.Unix(now, 0), qResetDay, p.Location)
		qPeriodStart = pStart.Unix()
		pEndUnix = pEnd.Unix()
		curUsed = SaturatingAddSignedInt64(0, qCalib)
		if qBytes > 0 {
			if float64(curUsed) >= float64(qBytes)*0.8 {
				qWarn80 = 1
			}
			if curUsed >= qBytes {
				qWarn100 = 1
				qExceeded = 1
			}
		}
	}

	var nextSort int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort), 0) + 1 FROM nodes`).Scan(&nextSort); err != nil {
		return Node{}, fmt.Errorf("store: next node sort: %w", err)
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO nodes (
			name, address, egress_ips, country_code, token_hash, token_enc,
			enabled, revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort,
			quota_bytes, quota_reset_day, quota_mode, quota_calib_bytes, quota_action,
			quota_exceeded, quota_warned_80, quota_warned_100, quota_period_start, renew_price, renew_at,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 1, 0, 0, '', '{}', 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.Address, p.EgressIPs, p.CountryCode, p.TokenHash, p.TokenEnc, nextSort,
		qBytes, qResetDay, qMode, qCalib, qAction,
		qExceeded, qWarn80, qWarn100, qPeriodStart, renewPrice, renewAt,
		now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Node{}, fmt.Errorf("store: create node %q: %w", p.Name, ErrConflict)
		}
		return Node{}, fmt.Errorf("store: create node %q: %w", p.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Node{}, fmt.Errorf("store: create node last insert id: %w", err)
	}

	if p.Quota != nil && qBytes > 0 {
		pct := float64(curUsed) * 100 / float64(qBytes)
		basePayload := map[string]any{
			"node_name":    p.Name,
			"used_bytes":   curUsed,
			"quota_bytes":  qBytes,
			"percent":      pct,
			"period_start": qPeriodStart,
			"period_end":   pEndUnix,
			"quota_action": qAction,
		}
		if qWarn80 == 1 {
			if err := insertEventTx(ctx, tx, EventNodeQuota80, id, basePayload, now); err != nil {
				return Node{}, err
			}
		}
		if qWarn100 == 1 {
			if err := insertEventTx(ctx, tx, EventNodeQuota100, id, basePayload, now); err != nil {
				return Node{}, err
			}
		}
		if qExceeded == 1 {
			if err := insertEventTx(ctx, tx, EventNodeQuotaExceeded, id, basePayload, now); err != nil {
				return Node{}, err
			}
		}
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
	if p.AuditActor != "" {
		if aerr := CreateAuditLogTx(ctx, tx, p.AuditActor, "node.create", created.Name, map[string]any{
			"node_id":      created.ID,
			"address":      created.Address,
			"egress_ips":   created.EgressIPs,
			"country_code": created.CountryCode,
		}, p.AuditIP); aerr != nil {
			return Node{}, aerr
		}
	}
	if err := tx.Commit(); err != nil {
		return Node{}, fmt.Errorf("store: commit create node atomic %q: %w", p.Name, err)
	}
	return created, nil
}

// MaxNodeEgressIPs 限制单节点手工配置的出口 IP 数量上限。
const MaxNodeEgressIPs = 32

// NormalizeEgressIPs 校验并规范化节点的出口 IP 列表（支持逗号、中文逗号、分号、空白与换行分隔）。
// 返回规范化去重后的 IP 切片与逗号拼接的存储串；空输入返回 nil, "", nil。
func NormalizeEgressIPs(raw string) ([]string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, "", nil
	}
	if len(raw) > 2048 {
		return nil, "", fmt.Errorf("egress_ips must not exceed 2048 bytes")
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', '，', ';', '；', '\n', '\r', '\t', ' ':
			return true
		default:
			return false
		}
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		addr, err := netip.ParseAddr(p)
		if err != nil || !addr.IsValid() || addr.Zone() != "" {
			return nil, "", fmt.Errorf("invalid egress IP %q: must be a valid IPv4 or IPv6 address", p)
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, "", fmt.Errorf("invalid egress IP %q: loopback, multicast, broadcast, and unspecified addresses are not allowed", p)
		}
		norm := addr.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
		if len(out) > MaxNodeEgressIPs {
			return nil, "", fmt.Errorf("egress_ips must not exceed %d addresses", MaxNodeEgressIPs)
		}
	}
	sort.Strings(out)
	return out, strings.Join(out, ","), nil
}

// ParseEgressIPs 解析数据库中已规范化存储的 egress_ips 字段，跳过无效条目。
func ParseEgressIPs(raw string) []string {
	ips, _, err := NormalizeEgressIPs(raw)
	if err == nil {
		return ips
	}
	// 兜底：若库中存在脏条目，仅提取合法 IP，避免整条失效。
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		addr, perr := netip.ParseAddr(strings.TrimSpace(p))
		if perr != nil || !addr.IsValid() || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
			continue
		}
		norm := addr.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// CreateNodeFull 在单事务内按完整配置创建节点并记录一条完整 config_history（M12 历史回滚重建）。
func (s *Store) CreateNodeFull(
	ctx context.Context,
	name, address, relayAddress, egressIPs, countryCode, tokenHash, tokenEnc string,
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
			name, address, relay_address, egress_ips, country_code, token_hash, token_enc, enabled,
			revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq,
			sort, route_set_id,
			quota_bytes, quota_reset_day, quota_mode, quota_calib_bytes, quota_action,
			renew_price, renew_at,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, '', '{}', 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		name, address, relayAddress, egressIPs, countryCode, tokenHash, tokenEnc, boolToInt(enabled),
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

	// 删除前递归收集所有将被级联删除的转发（含本服务器上的转发以及指向本服务器入站/转发的跨服务器转发），
	// 同时收集被套餐引用的受影响中转/外部订阅节点及其跨服务器落地入站，以便删除后回收授权与端口。
	affectedNodeSet := make(map[int64]bool)
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE chain(id, node_id) AS (
		    SELECT f.id, f.node_id
		      FROM forwards f
		     WHERE (f.relay_inbound_id IS NOT NULL OR f.relay_forward_id IS NOT NULL)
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
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan affected relay node id: %w", err)
		}
		affectedNodeSet[nid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate affected relay nodes: %w", err)
	}

	// 收集将被级联删除且被套餐引用的中转/外部订阅节点（其落地入站位于其他服务器）
	planIDSet := make(map[int64]bool)
	crossLandingInbSet := make(map[int64]int64) // landing_inbound_id -> landing_node_id
	refRows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE del_fwds(id) AS (
		    SELECT f.id
		      FROM forwards f
		     WHERE f.node_id = ?
		        OR f.relay_inbound_id IN (SELECT id FROM inbounds WHERE node_id = ?)
		    UNION
		    SELECT f.id
		      FROM forwards f
		      JOIN del_fwds df ON f.relay_forward_id = df.id
		 )
		 SELECT DISTINCT psn.plan_id, sn.inbound_id, i.node_id
		   FROM plan_sub_nodes psn
		   JOIN sub_nodes sn ON sn.id = psn.sub_node_id
		   JOIN inbounds i ON i.id = sn.inbound_id
		  WHERE (sn.forward_id IN (SELECT id FROM del_fwds)
		         OR sn.ext_entry_id IN (SELECT id FROM ext_entries WHERE forward_id IN (SELECT id FROM del_fwds))
		         OR i.node_id = ?)`,
		id, id, id,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query plan refs before delete node %d: %w", id, err)
	}
	for refRows.Next() {
		var pid, inbID, landNodeID int64
		if err := refRows.Scan(&pid, &inbID, &landNodeID); err != nil {
			refRows.Close()
			return nil, fmt.Errorf("store: scan plan ref before delete node %d: %w", id, err)
		}
		planIDSet[pid] = true
		if landNodeID != id && inbID > 0 {
			crossLandingInbSet[inbID] = landNodeID
		}
	}
	refRows.Close()
	if err := refRows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate plan refs before delete node %d: %w", id, err)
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
	for _, pid := range sortedKeys(planIDSet) {
		inbIDs, err := s.derivePlanInboundIDsTx(ctx, tx, pid)
		if err != nil {
			return nil, err
		}
		if err := recordPlanInboundsHistoryTx(ctx, tx, pid, inbIDs, now); err != nil {
			return nil, err
		}
	}
	if len(crossLandingInbSet) > 0 {
		var changedInbIDs []int64
		for inbID, landNodeID := range crossLandingInbSet {
			changed, err := syncInboundUserPortsWithDiffTx(ctx, tx, inbID)
			if err != nil {
				return nil, err
			}
			affectedNodeSet[landNodeID] = true
			if changed {
				changedInbIDs = append(changedInbIDs, inbID)
			}
		}
		if len(changedInbIDs) > 0 {
			relNodes, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, changedInbIDs, now)
			if err != nil {
				return nil, err
			}
			for _, rnid := range relNodes {
				if rnid != id {
					affectedNodeSet[rnid] = true
				}
			}
		}
	}
	delete(affectedNodeSet, id)
	affectedNodes := sortedKeys(affectedNodeSet)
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

// UpdateNodeLocalAddrs 更新 Agent 上报的本机可用出口地址列表（JSON）。
func (s *Store) UpdateNodeLocalAddrs(ctx context.Context, id int64, localAddrsJSON string) error {
	if strings.TrimSpace(localAddrsJSON) == "" {
		localAddrsJSON = "[]"
	}
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET local_addrs_json = ?, updated_at = ? WHERE id = ?`,
		localAddrsJSON, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node %d local_addrs: %w", id, err)
	}
	return nil
}

// ParseNodeLocalAddrs 解析 nodes.local_addrs_json 字段。
func ParseNodeLocalAddrs(raw string) []wire.LocalAddr {
	if strings.TrimSpace(raw) == "" || raw == "[]" {
		return []wire.LocalAddr{}
	}
	var out []wire.LocalAddr
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []wire.LocalAddr{}
	}
	return out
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

// ErrNodeListChanged 表示重排节点时传入的 ID 集合与当前数据库中的全部节点集合不一致（期间有新增或删除）。
var ErrNodeListChanged = errors.New("store: node list changed")

// ErrInvalidNodeOrder 表示重排节点时传入的 ID 列表为空、含非正数或重复值。
var ErrInvalidNodeOrder = errors.New("store: invalid node order")

// ReorderNodes 在单事务内将全部节点的 sort 更新为 1..N（NODESORT）：
// - ids 必须是当前全部现有节点 ID 的一个排列，否则返回 ErrNodeListChanged 且不写入任何数据；
// - 若现有展示顺序（ORDER BY sort ASC, id ASC）与 ids 完全一致，不写库并返回 updated=0；
// - 只更新 sort 发生变化的行，不改 revision / applied_rev，不写逐节点配置历史。
func (s *Store) ReorderNodes(ctx context.Context, ids []int64) (int, error) {
	if len(ids) == 0 {
		return 0, ErrInvalidNodeOrder
	}
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return 0, fmt.Errorf("store: non-positive node id %d: %w", id, ErrInvalidNodeOrder)
		}
		if _, dup := seen[id]; dup {
			return 0, fmt.Errorf("store: duplicate node id %d: %w", id, ErrInvalidNodeOrder)
		}
		seen[id] = struct{}{}
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin reorder nodes: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT id, sort FROM nodes ORDER BY sort ASC, id ASC`)
	if err != nil {
		return 0, fmt.Errorf("store: list nodes for reorder: %w", err)
	}
	var curIDs []int64
	curSort := make(map[int64]int)
	for rows.Next() {
		var id int64
		var sortVal int
		if err := rows.Scan(&id, &sortVal); err != nil {
			rows.Close()
			return 0, fmt.Errorf("store: scan node for reorder: %w", err)
		}
		curIDs = append(curIDs, id)
		curSort[id] = sortVal
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("store: iter nodes for reorder: %w", err)
	}
	rows.Close()

	if len(ids) != len(curIDs) {
		return 0, ErrNodeListChanged
	}
	sameOrder := true
	for i, id := range ids {
		if _, ok := curSort[id]; !ok {
			return 0, ErrNodeListChanged
		}
		if curIDs[i] != id {
			sameOrder = false
		}
	}
	if sameOrder {
		return 0, nil
	}

	stmt, err := tx.PrepareContext(ctx, `UPDATE nodes SET sort = ? WHERE id = ?`)
	if err != nil {
		return 0, fmt.Errorf("store: prepare reorder nodes: %w", err)
	}
	defer stmt.Close()

	updated := 0
	for i, id := range ids {
		wantSort := i + 1
		if curSort[id] == wantSort {
			continue
		}
		if _, err := stmt.ExecContext(ctx, wantSort, id); err != nil {
			return 0, fmt.Errorf("store: update node %d sort: %w", id, err)
		}
		updated++
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit reorder nodes: %w", err)
	}
	return updated, nil
}
