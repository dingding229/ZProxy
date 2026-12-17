package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	SubNodeKindDirect   = "direct"
	SubNodeKindRelay    = "relay"
	SubNodeKindExternal = "external"

	MaxSubNodeNameLen = 64
)

// ErrInvalidSubNodeName 表示订阅节点自定义名称不符合长度或字符校验规则。
var ErrInvalidSubNodeName = errors.New("store: invalid sub_node name")

// ValidateSubNodeName 规范化并校验订阅节点自定义名称：
// 去掉首尾空白；空字符串表示恢复默认模板；非空时长度不超过 64 字符，且禁止换行与控制字符。
func ValidateSubNodeName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if utf8.RuneCountInString(s) > MaxSubNodeNameLen {
		return "", fmt.Errorf("%w: 名称长度不能超过 %d 个字符", ErrInvalidSubNodeName, MaxSubNodeNameLen)
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: 名称不能包含换行或控制字符", ErrInvalidSubNodeName)
		}
	}
	return s, nil
}

// SubNode 表示一个订阅节点实体：每个入站的直连节点（kind=direct）、每条中转转发对应的中转节点（kind=relay）
// 以及每个外部入口对应的外部节点（kind=external）。
type SubNode struct {
	ID          int64  `json:"id"`
	Kind        string `json:"kind"` // direct | relay | external
	InboundID   int64  `json:"inbound_id"`
	ForwardID   *int64 `json:"forward_id,omitempty"`
	ExtEntryID  *int64 `json:"ext_entry_id,omitempty"`
	Name        string `json:"name"`         // 自定义名称（空表示使用全局模板）
	DefaultName string `json:"default_name"` // 按当前全局模板渲染出的默认名称（非落库）
	DisplayName string `json:"display_name"` // 最终展示名称（按自定义名优先于全局模板渲染，非落库）
	Visible     bool   `json:"visible"`
	Sort        int    `json:"sort"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`

	// 关联展示字段（JOIN 填充）
	LandingNodeID           int64   `json:"landing_node_id"`
	LandingNodeName         string  `json:"landing_node_name"`
	LandingNodeCountryCode  string  `json:"-"`
	LandingNodeAddress      string  `json:"landing_node_address"`
	LandingNodeReportedIPv4 string  `json:"-"`
	LandingNodeReportedIPv6 string  `json:"-"`
	LandingNodeEnabled      bool    `json:"landing_node_enabled"`
	InboundTag              string  `json:"inbound_tag"`
	InboundName             string  `json:"inbound_name"`
	InboundProtocol         string  `json:"inbound_protocol"`
	InboundPort             int     `json:"inbound_port"`
	InboundPortEnd          int     `json:"inbound_port_end,omitempty"`
	InboundEnabled          bool    `json:"inbound_enabled"`
	InboundSettings         string  `json:"-"`
	RelayNodeID             int64   `json:"relay_node_id,omitempty"`
	RelayNodeName           string  `json:"relay_node_name,omitempty"`
	RelayNodeAddress        string  `json:"relay_node_address,omitempty"`
	RelayNodeEnabled        bool    `json:"relay_node_enabled,omitempty"`
	ForwardName             string  `json:"forward_name,omitempty"`
	ForwardPort             int     `json:"forward_port,omitempty"`
	ForwardPortEnd          int     `json:"forward_port_end,omitempty"`
	ForwardEnabled          bool    `json:"forward_enabled,omitempty"`
	ExtEntryName            string  `json:"ext_entry_name,omitempty"`
	ExtEntryHost            string  `json:"ext_entry_host,omitempty"`
	ExtEntryPort            int     `json:"ext_entry_port,omitempty"`
	ExtEntryPortEnd         int     `json:"ext_entry_port_end,omitempty"`
	ExtEntryEnabled         bool    `json:"ext_entry_enabled,omitempty"`
	ExtEntryTargetForwardID *int64  `json:"ext_entry_target_forward_id,omitempty"`
	ExtEntryUserID          *int64  `json:"ext_entry_user_id,omitempty"`
	ExtEntryUserName        string  `json:"ext_entry_user_name,omitempty"`
	PlanIDs                 []int64 `json:"plan_ids"`
	UserPort                int     `json:"user_port,omitempty"`
	MappedPort              int     `json:"mapped_port,omitempty"`
}

// SubNodeFilter 是 ListSubNodes 的过滤条件。
type SubNodeFilter struct {
	NodeID    int64  // 按落地节点或中转节点过滤
	InboundID int64  // 按落地入站过滤
	Kind      string // direct | relay | external | ""
	Visible   *bool  // nil 表示全部
}

// SubNodeSortItem 表示批量排序时的单条更新项。
type SubNodeSortItem struct {
	ID   int64 `json:"id"`
	Sort int   `json:"sort"`
}

const subNodeSelectSQL = `
SELECT sn.id, sn.kind, sn.inbound_id, sn.forward_id, sn.ext_entry_id, sn.name, sn.visible, sn.sort, sn.created_at, sn.updated_at,
       ln.id, ln.name, COALESCE(ln.country_code, ''), ln.address, COALESCE(ln.reported_ipv4, ''), COALESCE(ln.reported_ipv6, ''), ln.enabled,
       i.tag, i.name, i.protocol, i.port, i.settings_json, i.enabled,
       COALESCE(rn.id, 0), COALESCE(rn.name, ''), COALESCE(rn.address, ''), COALESCE(rn.enabled, 0),
       COALESCE(f.name, ''), COALESCE(f.port, 0), COALESCE(f.port_span, 1), COALESCE(f.enabled, 0),
       COALESCE(ee.name, ''), COALESCE(ee.host, ''), COALESCE(ee.port, 0), COALESCE(ee.enabled, 0), ee.forward_id, ee.user_id, COALESCE(eeu.name, '')
  FROM sub_nodes sn
  JOIN inbounds i ON i.id = sn.inbound_id
  JOIN nodes ln ON ln.id = i.node_id
  LEFT JOIN ext_entries ee ON ee.id = sn.ext_entry_id
  LEFT JOIN users eeu ON eeu.id = ee.user_id
  LEFT JOIN forwards f ON f.id = COALESCE(sn.forward_id, ee.forward_id)
  LEFT JOIN nodes rn ON rn.id = f.node_id`

func scanSubNode(scan func(...any) error) (SubNode, error) {
	var sn SubNode
	var fwdID, extEntryID, extTargetFwdID, extUserID sql.NullInt64
	var visible, lnEnabled, inbEnabled, rnEnabled, fwdEnabled, extEnabled int
	var fwdSpan int
	err := scan(
		&sn.ID, &sn.Kind, &sn.InboundID, &fwdID, &extEntryID, &sn.Name, &visible, &sn.Sort, &sn.CreatedAt, &sn.UpdatedAt,
		&sn.LandingNodeID, &sn.LandingNodeName, &sn.LandingNodeCountryCode, &sn.LandingNodeAddress, &sn.LandingNodeReportedIPv4, &sn.LandingNodeReportedIPv6, &lnEnabled,
		&sn.InboundTag, &sn.InboundName, &sn.InboundProtocol, &sn.InboundPort, &sn.InboundSettings, &inbEnabled,
		&sn.RelayNodeID, &sn.RelayNodeName, &sn.RelayNodeAddress, &rnEnabled,
		&sn.ForwardName, &sn.ForwardPort, &fwdSpan, &fwdEnabled,
		&sn.ExtEntryName, &sn.ExtEntryHost, &sn.ExtEntryPort, &extEnabled, &extTargetFwdID, &extUserID, &sn.ExtEntryUserName,
	)
	if err != nil {
		return SubNode{}, err
	}
	if fwdID.Valid {
		v := fwdID.Int64
		sn.ForwardID = &v
	}
	if extEntryID.Valid {
		v := extEntryID.Int64
		sn.ExtEntryID = &v
	}
	if extTargetFwdID.Valid {
		v := extTargetFwdID.Int64
		sn.ExtEntryTargetForwardID = &v
	}
	if extUserID.Valid {
		v := extUserID.Int64
		sn.ExtEntryUserID = &v
	}
	sn.Visible = visible != 0
	sn.LandingNodeEnabled = lnEnabled != 0
	sn.InboundEnabled = inbEnabled != 0
	sn.RelayNodeEnabled = rnEnabled != 0
	sn.ForwardEnabled = fwdEnabled != 0
	sn.ExtEntryEnabled = extEnabled != 0
	if start, end, isRange := InboundPortRange(sn.InboundProtocol, sn.InboundSettings); isRange {
		sn.InboundPort = start
		sn.InboundPortEnd = end
	}
	if sn.ForwardPort > 0 && fwdSpan > 1 {
		sn.ForwardPortEnd = sn.ForwardPort + fwdSpan - 1
	}
	if sn.Kind == SubNodeKindExternal && sn.ExtEntryPort > 0 {
		span := 1
		if sn.ExtEntryUserID == nil || *sn.ExtEntryUserID <= 0 {
			if sn.ExtEntryTargetForwardID != nil {
				if fwdSpan > 1 {
					span = fwdSpan
				}
			} else if sn.InboundPortEnd > sn.InboundPort {
				span = sn.InboundPortEnd - sn.InboundPort + 1
			}
		}
		if span > 1 {
			endPort := sn.ExtEntryPort + span - 1
			if endPort > 65535 {
				endPort = 65535
			}
			sn.ExtEntryPortEnd = endPort
		}
	}
	sn.PlanIDs = []int64{}
	return sn, nil
}

func nextSubNodeSortTx(ctx context.Context, tx *sql.Tx) (int, error) {
	var maxSort int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort), 0) FROM sub_nodes`).Scan(&maxSort); err != nil {
		return 0, fmt.Errorf("store: query max sub_node sort: %w", err)
	}
	return maxSort + 10, nil
}

// ensureDirectSubNodeTx 在创建入站的同一事务内自动插入对应的直连订阅节点。
func ensureDirectSubNodeTx(ctx context.Context, tx *sql.Tx, inboundID, now int64) (int64, error) {
	sortVal, err := nextSubNodeSortTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO sub_nodes (kind, inbound_id, forward_id, visible, sort, created_at, updated_at)
		 VALUES (?, ?, NULL, 1, ?, ?, ?)`,
		SubNodeKindDirect, inboundID, sortVal, now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("store: insert direct sub_node for inbound %d: %w", inboundID, err)
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// ensureRelaySubNodeTx 在创建中转转发的同一事务内自动插入对应的中转订阅节点。
func ensureRelaySubNodeTx(ctx context.Context, tx *sql.Tx, landingInboundID, forwardID, now int64) (int64, error) {
	if landingInboundID <= 0 || forwardID <= 0 {
		return 0, nil
	}
	sortVal, err := nextSubNodeSortTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO sub_nodes (kind, inbound_id, forward_id, visible, sort, created_at, updated_at)
		 VALUES (?, ?, ?, 1, ?, ?, ?)`,
		SubNodeKindRelay, landingInboundID, forwardID, sortVal, now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("store: insert relay sub_node for forward %d: %w", forwardID, err)
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// ensureExternalSubNodeTx 在创建外部入口的同一事务内自动插入对应的外部订阅节点。
func ensureExternalSubNodeTx(ctx context.Context, tx *sql.Tx, landingInboundID, extEntryID, now int64) (int64, error) {
	if landingInboundID <= 0 || extEntryID <= 0 {
		return 0, nil
	}
	sortVal, err := nextSubNodeSortTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO sub_nodes (kind, inbound_id, forward_id, ext_entry_id, visible, sort, created_at, updated_at)
		 VALUES (?, ?, NULL, ?, 1, ?, ?, ?)`,
		SubNodeKindExternal, landingInboundID, extEntryID, sortVal, now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("store: insert external sub_node for ext_entry %d: %w", extEntryID, err)
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// updateRelaySubNodeInboundTx 在转发切换目标入站/上游转发时同步更新对应中转订阅节点及指向该转发的外部入口订阅节点的落地 inbound_id。
func updateRelaySubNodeInboundTx(ctx context.Context, tx *sql.Tx, forwardID, landingInboundID, now int64) error {
	if forwardID <= 0 || landingInboundID <= 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sub_nodes SET inbound_id = ?, updated_at = ? WHERE kind = ? AND forward_id = ?`,
		landingInboundID, now, SubNodeKindRelay, forwardID,
	); err != nil {
		return fmt.Errorf("store: update relay sub_node inbound for forward %d: %w", forwardID, err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sub_nodes
		    SET inbound_id = ?, updated_at = ?
		  WHERE kind = ?
		    AND ext_entry_id IN (SELECT id FROM ext_entries WHERE forward_id = ?)`,
		landingInboundID, now, SubNodeKindExternal, forwardID,
	); err != nil {
		return fmt.Errorf("store: update external sub_node inbound for forward %d: %w", forwardID, err)
	}
	return nil
}

// resolveForwardLandingInboundTx 沿 relay_forward_id 链向上查找转发的最终落地 inbound_id。
func resolveForwardLandingInboundTx(ctx context.Context, tx *sql.Tx, relayInboundID, relayForwardID *int64) (int64, error) {
	if relayInboundID != nil && *relayInboundID > 0 {
		return *relayInboundID, nil
	}
	if relayForwardID == nil || *relayForwardID <= 0 {
		return 0, nil
	}
	curID := *relayForwardID
	for depth := 0; depth < MaxForwardChainHops+4; depth++ {
		var inbID, upFwdID sql.NullInt64
		err := tx.QueryRowContext(ctx,
			`SELECT relay_inbound_id, relay_forward_id FROM forwards WHERE id = ?`,
			curID,
		).Scan(&inbID, &upFwdID)
		if err != nil {
			return 0, err
		}
		if inbID.Valid && inbID.Int64 > 0 {
			return inbID.Int64, nil
		}
		if upFwdID.Valid && upFwdID.Int64 > 0 {
			curID = upFwdID.Int64
			continue
		}
		return 0, nil
	}
	return 0, ErrForwardChainCycle
}

func (s *Store) attachSubNodePlanIDs(ctx context.Context, items []SubNode) error {
	if len(items) == 0 {
		return nil
	}
	idxByID := make(map[int64]int, len(items))
	args := make([]any, 0, len(items))
	for i := range items {
		idxByID[items[i].ID] = i
		args = append(args, items[i].ID)
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT sub_node_id, plan_id FROM plan_sub_nodes WHERE sub_node_id IN (`+sqlPlaceholders(len(args))+`) ORDER BY sub_node_id ASC, plan_id ASC`,
		args...,
	)
	if err != nil {
		return fmt.Errorf("store: load plan_sub_nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var snID, planID int64
		if err := rows.Scan(&snID, &planID); err != nil {
			return fmt.Errorf("store: scan plan_sub_node: %w", err)
		}
		if idx, ok := idxByID[snID]; ok {
			items[idx].PlanIDs = append(items[idx].PlanIDs, planID)
		}
	}
	return rows.Err()
}

// ListSubNodes 按条件列出全部订阅节点（按 sort ASC, id ASC 排序）。
func (s *Store) ListSubNodes(ctx context.Context, f SubNodeFilter) ([]SubNode, error) {
	var conds []string
	var args []any
	if f.NodeID > 0 {
		conds = append(conds, `(i.node_id = ? OR f.node_id = ?)`)
		args = append(args, f.NodeID, f.NodeID)
	}
	if f.InboundID > 0 {
		conds = append(conds, `sn.inbound_id = ?`)
		args = append(args, f.InboundID)
	}
	if f.Kind != "" {
		conds = append(conds, `sn.kind = ?`)
		args = append(args, f.Kind)
	}
	if f.Visible != nil {
		v := 0
		if *f.Visible {
			v = 1
		}
		conds = append(conds, `sn.visible = ?`)
		args = append(args, v)
	}
	q := subNodeSelectSQL
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY sn.sort ASC, sn.id ASC`

	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list sub_nodes: %w", err)
	}
	defer rows.Close()

	out := make([]SubNode, 0)
	for rows.Next() {
		sn, err := scanSubNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan sub_node: %w", err)
		}
		out = append(out, sn)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachSubNodePlanIDs(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetSubNode 按 ID 查询单个订阅节点。
func (s *Store) GetSubNode(ctx context.Context, id int64) (SubNode, error) {
	sn, err := scanSubNode(s.DB.QueryRowContext(ctx, subNodeSelectSQL+` WHERE sn.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return SubNode{}, ErrNotFound
	}
	if err != nil {
		return SubNode{}, fmt.Errorf("store: get sub_node %d: %w", id, err)
	}
	items := []SubNode{sn}
	if err := s.attachSubNodePlanIDs(ctx, items); err != nil {
		return SubNode{}, err
	}
	return items[0], nil
}

// ListVisibleSubNodesForUser 返回用户所有 active 套餐勾选的且 visible=1 的订阅节点并集，按 sort ASC, id ASC 排序。
func (s *Store) ListVisibleSubNodesForUser(ctx context.Context, userID int64) ([]SubNode, error) {
	rows, err := s.DB.QueryContext(ctx,
		subNodeSelectSQL+`
		  WHERE sn.visible = 1
		    AND EXISTS (
		          SELECT 1
		            FROM user_plans up
		            JOIN plan_sub_nodes psn ON psn.plan_id = up.plan_id
		           WHERE up.user_id = ?
		             AND up.status = 'active'
		             AND psn.sub_node_id = sn.id
		        )
		  ORDER BY sn.sort ASC, sn.id ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list visible sub_nodes for user %d: %w", userID, err)
	}
	defer rows.Close()

	out := make([]SubNode, 0)
	for rows.Next() {
		sn, err := scanSubNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan user visible sub_node: %w", err)
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// ListAuthorizedSubNodesForUser 返回用户所有 active 套餐勾选的全部订阅节点（包含隐藏节点），按 sort ASC, id ASC 排序。
func (s *Store) ListAuthorizedSubNodesForUser(ctx context.Context, userID int64) ([]SubNode, error) {
	rows, err := s.DB.QueryContext(ctx,
		subNodeSelectSQL+`
		  WHERE EXISTS (
		          SELECT 1
		            FROM user_plans up
		            JOIN plan_sub_nodes psn ON psn.plan_id = up.plan_id
		           WHERE up.user_id = ?
		             AND up.status = 'active'
		             AND psn.sub_node_id = sn.id
		        )
		  ORDER BY sn.sort ASC, sn.id ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list authorized sub_nodes for user %d: %w", userID, err)
	}
	defer rows.Close()

	out := make([]SubNode, 0)
	for rows.Next() {
		sn, err := scanSubNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan user authorized sub_node: %w", err)
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// UpdateSubNode 更新单个订阅节点的显示开关、排序值与自定义名称（nil 表示保持不变，空字符串表示恢复默认）。
func (s *Store) UpdateSubNode(ctx context.Context, id int64, visible *bool, sortVal *int, name *string) (SubNode, error) {
	cur, err := s.GetSubNode(ctx, id)
	if err != nil {
		return SubNode{}, err
	}
	vis := cur.Visible
	if visible != nil {
		vis = *visible
	}
	sv := cur.Sort
	if sortVal != nil {
		sv = *sortVal
	}
	nm := cur.Name
	if name != nil {
		validated, err := ValidateSubNodeName(*name)
		if err != nil {
			return SubNode{}, err
		}
		nm = validated
	}
	visInt := 0
	if vis {
		visInt = 1
	}
	now := Now()
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE sub_nodes SET visible = ?, sort = ?, name = ?, updated_at = ? WHERE id = ?`,
		visInt, sv, nm, now, id,
	); err != nil {
		return SubNode{}, fmt.Errorf("store: update sub_node %d: %w", id, err)
	}
	return s.GetSubNode(ctx, id)
}

// ReorderSubNodes 在单个事务内批量更新订阅节点排序值，并将全部订阅节点的 sort 连续规范化为 10, 20, 30...。
func (s *Store) ReorderSubNodes(ctx context.Context, items []SubNodeSortItem) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin reorder sub_nodes: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	for _, it := range items {
		if it.ID <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE sub_nodes SET sort = ?, updated_at = ? WHERE id = ?`,
			it.Sort, now, it.ID,
		); err != nil {
			return fmt.Errorf("store: reorder sub_node %d: %w", it.ID, err)
		}
	}

	type sortRow struct {
		id   int64
		sort int
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, sort FROM sub_nodes ORDER BY sort ASC, id ASC`)
	if err != nil {
		return fmt.Errorf("store: list sub_nodes for normalize: %w", err)
	}
	var ordered []sortRow
	for rows.Next() {
		var r sortRow
		if err := rows.Scan(&r.id, &r.sort); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan sub_node for normalize: %w", err)
		}
		ordered = append(ordered, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: iterate sub_nodes for normalize: %w", err)
	}
	rows.Close()

	for idx, r := range ordered {
		want := (idx + 1) * 10
		if r.sort != want {
			if _, err := tx.ExecContext(ctx,
				`UPDATE sub_nodes SET sort = ?, updated_at = ? WHERE id = ?`,
				want, now, r.id,
			); err != nil {
				return fmt.Errorf("store: normalize sub_node %d sort: %w", r.id, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit reorder sub_nodes: %w", err)
	}
	return nil
}

// BatchSetSubNodesVisible 在单个事务内批量更新订阅节点显示开关。
func (s *Store) BatchSetSubNodesVisible(ctx context.Context, ids []int64, visible bool) (int64, error) {
	uniq := dedupPositiveIDs(ids)
	if len(uniq) == 0 {
		return 0, nil
	}
	visInt := 0
	if visible {
		visInt = 1
	}
	now := Now()
	args := make([]any, 0, len(uniq)+2)
	args = append(args, visInt, now)
	args = append(args, int64Args(uniq)...)
	res, err := s.DB.ExecContext(ctx,
		`UPDATE sub_nodes SET visible = ?, updated_at = ? WHERE id IN (`+sqlPlaceholders(len(uniq))+`)`,
		args...,
	)
	if err != nil {
		return 0, fmt.Errorf("store: batch set sub_nodes visible: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ApplyRegenerateSubNodeNamesTx 在单个事务内清空指定订阅节点的自定义名称，并批量更新指定入站的自动生成名称。
// 仅改 sub_nodes.name 与 inbounds.name，不改动 sort、visible、套餐关系、用户端口或节点配置版本。
func (s *Store) ApplyRegenerateSubNodeNamesTx(
	ctx context.Context,
	clearSubNodeIDs []int64,
	inboundUpdates []InboundNameUpdate,
) (clearedSubNodes int, updatedInbounds int, err error) {
	if len(clearSubNodeIDs) == 0 && len(inboundUpdates) == 0 {
		return 0, 0, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("store: begin regenerate sub_node names: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	for _, id := range clearSubNodeIDs {
		res, err := tx.ExecContext(ctx,
			`UPDATE sub_nodes SET name = '', updated_at = ? WHERE id = ? AND name != ''`,
			now, id,
		)
		if err != nil {
			return 0, 0, fmt.Errorf("store: clear sub_node %d name: %w", id, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			clearedSubNodes += int(n)
		}
	}
	for _, u := range inboundUpdates {
		res, err := tx.ExecContext(ctx,
			`UPDATE inbounds SET name = ?, updated_at = ? WHERE id = ? AND name != ?`,
			u.NewName, now, u.InboundID, u.NewName,
		)
		if err != nil {
			return 0, 0, fmt.Errorf("store: update inbound %d name: %w", u.InboundID, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updatedInbounds += int(n)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("store: commit regenerate sub_node names: %w", err)
	}
	return clearedSubNodes, updatedInbounds, nil
}
