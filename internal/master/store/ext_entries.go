package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxExtEntryNameLen   = 64
	MaxExtEntryRemarkLen = 256
)

var (
	ErrExtEntryInvalid        = errors.New("store: invalid ext_entry")
	ErrExtEntryDuplicate      = errors.New("store: duplicate ext_entry host and port")
	ErrExtEntrySameAsTarget   = errors.New("store: ext_entry matches target address and port")
	ErrExtEntryTargetNotRelay = errors.New("store: forward target is not a relay forward")
	ErrExtEntryUserNotFound   = errors.New("store: ext_entry bound user not found")
)

// ExtEntry 表示一条入站或中转转发的外部入口记录及其关联摘要。
type ExtEntry struct {
	ID        int64  `json:"id"`
	InboundID *int64 `json:"inbound_id,omitempty"`
	ForwardID *int64 `json:"forward_id,omitempty"`
	UserID    *int64 `json:"user_id,omitempty"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	SourceIPs string `json:"source_ips"`
	Enabled   bool   `json:"enabled"`
	Remark    string `json:"remark"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`

	// 关联摘要（JOIN / 解析填充）
	SubNodeID              int64      `json:"sub_node_id,omitempty"`
	UserName               string     `json:"user_name,omitempty"`
	UserPort               int        `json:"user_port"`
	UserPortUnassigned     bool       `json:"user_port_unassigned"`
	LandingInboundID       int64      `json:"landing_inbound_id,omitempty"`
	LandingInboundName     string     `json:"landing_inbound_name,omitempty"`
	LandingInboundPort     int        `json:"landing_inbound_port,omitempty"`
	LandingInboundPortEnd  int        `json:"landing_inbound_port_end,omitempty"`
	LandingInboundProtocol string     `json:"landing_inbound_protocol,omitempty"`
	LandingNodeID          int64      `json:"landing_node_id,omitempty"`
	LandingNodeName        string     `json:"landing_node_name,omitempty"`
	TargetNodeID           int64      `json:"target_node_id,omitempty"`
	TargetNodeName         string     `json:"target_node_name,omitempty"`
	TargetNodeAddress      string     `json:"target_node_address,omitempty"`
	TargetNodeRelayAddress string     `json:"target_node_relay_address,omitempty"`
	TargetNodeReportedIPv4 string     `json:"target_node_reported_ipv4,omitempty"`
	TargetNodeReportedIPv6 string     `json:"target_node_reported_ipv6,omitempty"`
	TargetForwardName      string     `json:"target_forward_name,omitempty"`
	TargetListenPort       int        `json:"target_listen_port,omitempty"`
	TargetPublicPort       int        `json:"target_public_port,omitempty"`
	TargetNetwork          string     `json:"target_network,omitempty"`
	PortSpan               int        `json:"port_span,omitempty"`
	PortEnd                int        `json:"port_end,omitempty"`
	EffectiveEnabled       bool       `json:"effective_enabled"`
	Chain                  []ChainHop `json:"chain,omitempty"`
}

// ExtEntryInput 是创建或更新外部入口的入参。
type ExtEntryInput struct {
	InboundID *int64
	ForwardID *int64
	UserID    *int64
	Name      string
	Host      string
	Port      int
	SourceIPs string
	Enabled   bool
	Remark    string
}

// ExtEntrySnapshot 用于 config_history 的外部入口快照。
type ExtEntrySnapshot struct {
	ID        int64  `json:"id"`
	InboundID *int64 `json:"inbound_id,omitempty"`
	ForwardID *int64 `json:"forward_id,omitempty"`
	UserID    *int64 `json:"user_id,omitempty"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	SourceIPs string `json:"source_ips"`
	Enabled   bool   `json:"enabled"`
	Remark    string `json:"remark"`
}

func makeExtEntrySnapshot(e ExtEntry) ExtEntrySnapshot {
	return ExtEntrySnapshot{
		ID:        e.ID,
		InboundID: e.InboundID,
		ForwardID: e.ForwardID,
		UserID:    e.UserID,
		Name:      e.Name,
		Host:      e.Host,
		Port:      e.Port,
		SourceIPs: e.SourceIPs,
		Enabled:   e.Enabled,
		Remark:    e.Remark,
	}
}

// ExtEntrySub 是供订阅生成器使用的已解析外部入口。
type ExtEntrySub struct {
	ID               int64
	InboundID        *int64
	ForwardID        *int64
	UserID           *int64
	LandingInboundID int64
	Name             string
	Host             string
	Port             int
	Enabled          bool
	EffectiveEnabled bool
	PortSpan         int
	StripAddrs       []string
}

// ExtEntrySourceIPs 描述一条启用中的外部入口对应的来源 IP 排除信息。
type ExtEntrySourceIPs struct {
	EntryID      int64
	EntryName    string
	TargetNodeID int64
	Host         string
	SourceIPs    []string
}

// ValidateExtEntryName 校验并规范化外部入口名称。
func ValidateExtEntryName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: 名称不能为空", ErrExtEntryInvalid)
	}
	if utf8.RuneCountInString(s) > MaxExtEntryNameLen {
		return "", fmt.Errorf("%w: 名称长度不能超过 %d 个字符", ErrExtEntryInvalid, MaxExtEntryNameLen)
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: 名称不能包含换行或控制字符", ErrExtEntryInvalid)
		}
	}
	return s, nil
}

// ValidateExtEntryHost 校验并规范化外部入口地址（域名、IPv4 或 IPv6）。
func ValidateExtEntryHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: 外部地址不能为空", ErrExtEntryInvalid)
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return "", fmt.Errorf("%w: 外部地址不能为空", ErrExtEntryInvalid)
	}
	if len(s) > 253 {
		return "", fmt.Errorf("%w: 外部地址过长", ErrExtEntryInvalid)
	}
	if strings.ContainsAny(s, " \t\r\n/\\?#") {
		return "", fmt.Errorf("%w: 外部地址格式无效，请填写纯域名或 IP（不要包含协议头或路径）", ErrExtEntryInvalid)
	}

	// 1. 尝试按 IPv4 / IPv6 解析
	if addr, err := netip.ParseAddr(s); err == nil {
		if !addr.IsValid() || addr.Zone() != "" {
			return "", fmt.Errorf("%w: 外部 IP 地址无效", ErrExtEntryInvalid)
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", fmt.Errorf("%w: 外部地址不能使用回环、未指定、组播或广播地址", ErrExtEntryInvalid)
		}
		return addr.String(), nil
	}

	// 含冒号但非合法 IPv6：可能是误填了 host:port
	if strings.Contains(s, ":") {
		return "", fmt.Errorf("%w: 外部地址格式无效（请将端口填写到端口栏）", ErrExtEntryInvalid)
	}

	// 2. 按域名校验
	lower := strings.ToLower(strings.TrimSuffix(s, "."))
	if lower == "" || lower == "localhost" {
		return "", fmt.Errorf("%w: 外部地址不能使用 localhost", ErrExtEntryInvalid)
	}
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: 外部地址请填写有效的域名、IPv4 或 IPv6 地址", ErrExtEntryInvalid)
	}
	allDigits := true
	for _, lb := range labels {
		if len(lb) == 0 || len(lb) > 63 {
			return "", fmt.Errorf("%w: 外部域名格式无效", ErrExtEntryInvalid)
		}
		if lb[0] == '-' || lb[len(lb)-1] == '-' {
			return "", fmt.Errorf("%w: 外部域名标签不能以连字符开头或结尾", ErrExtEntryInvalid)
		}
		for i := 0; i < len(lb); i++ {
			c := lb[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("%w: 外部域名包含非法字符", ErrExtEntryInvalid)
			}
			if c < '0' || c > '9' {
				allDigits = false
			}
		}
	}
	if allDigits {
		return "", fmt.Errorf("%w: 外部地址格式无效", ErrExtEntryInvalid)
	}
	return lower, nil
}

// ValidateExtEntrySourceIPs 校验并规范化外部入口的转发源 IP 列表（复用 NormalizeEgressIPs 规则）。
func ValidateExtEntrySourceIPs(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 2048 {
		return "", fmt.Errorf("%w: 转发源 IP 内容过长", ErrExtEntryInvalid)
	}
	// 显式拒绝 CIDR（如 0.0.0.0/0）并给出清晰中文提示
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		switch r {
		case ',', '，', ';', '；', '\n', '\r', '\t', ' ':
			return true
		default:
			return false
		}
	})
	for _, p := range parts {
		if strings.Contains(p, "/") {
			return "", fmt.Errorf("%w: 转发源 IP %q 不能使用网段（CIDR），请填写具体 IPv4 或 IPv6 地址", ErrExtEntryInvalid, p)
		}
	}
	_, norm, err := NormalizeEgressIPs(trimmed)
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "loopback"):
			return "", fmt.Errorf("%w: 转发源 IP 不能包含回环、未指定、组播或广播地址", ErrExtEntryInvalid)
		case strings.Contains(msg, "must not exceed"):
			return "", fmt.Errorf("%w: 转发源 IP 数量不能超过 %d 个", ErrExtEntryInvalid, MaxNodeEgressIPs)
		default:
			return "", fmt.Errorf("%w: 转发源 IP 格式无效，请填写合法的 IPv4 或 IPv6 地址", ErrExtEntryInvalid)
		}
	}
	return norm, nil
}

func hostEqual(a, b string) bool {
	na := strings.TrimSpace(strings.Trim(a, "[]"))
	nb := strings.TrimSpace(strings.Trim(b, "[]"))
	if na == "" || nb == "" {
		return false
	}
	if aa, err := netip.ParseAddr(na); err == nil {
		if ab, err := netip.ParseAddr(nb); err == nil {
			return aa.Unmap() == ab.Unmap()
		}
	}
	return strings.EqualFold(na, nb)
}

func normalizeExtEntryUserID(uid *int64) *int64 {
	if uid == nil || *uid <= 0 {
		return nil
	}
	v := *uid
	return &v
}

func sameOptInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func validateExtEntryTargetTx(ctx context.Context, tx *sql.Tx, inboundID, forwardID, userID *int64, host string, port int, excludeID int64, allowUnassignedBoundUser bool) (landingInboundID int64, span int, err error) {
	hasInb := inboundID != nil && *inboundID > 0
	hasFwd := forwardID != nil && *forwardID > 0
	if hasInb == hasFwd {
		return 0, 0, fmt.Errorf("%w: 外部入口必须且只能指定一个目标（入站或中转转发）", ErrExtEntryInvalid)
	}
	if port < 1 || port > 65535 {
		return 0, 0, fmt.Errorf("%w: 外部端口必须在 1-65535 之间", ErrExtEntryInvalid)
	}

	boundUID := normalizeExtEntryUserID(userID)

	var (
		landingInb     Inbound
		targetFullSpan int
		targetNode     Node
		targetListen   int
		targetPublic   int
		sameErrMsg     string
	)

	if hasInb {
		inb, err := getInboundTx(ctx, tx, *inboundID)
		if err != nil {
			return 0, 0, err
		}
		node, err := getNodeTx(ctx, tx, inb.NodeID)
		if err != nil {
			return 0, 0, err
		}
		startPort, _, sp, _ := RelayInboundPortRange(inb)
		if sp < 1 {
			sp = 1
		}
		landingInb = inb
		targetFullSpan = sp
		targetNode = node
		targetListen = startPort
		if targetListen <= 0 {
			targetListen = inb.Port
		}
		targetPublic = inb.PublicPort
		sameErrMsg = "外部地址与端口和目标服务器原直连节点完全相同，无需添加外部入口"
	} else {
		f, err := getForwardTx(ctx, tx, *forwardID)
		if err != nil {
			return 0, 0, err
		}
		landingID, err := resolveForwardLandingInboundTx(ctx, tx, f.RelayInboundID, f.RelayForwardID)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: 无法解析该转发对应的落地入站", ErrExtEntryTargetNotRelay)
		}
		if landingID <= 0 {
			return 0, 0, fmt.Errorf("%w: 普通转发不生成订阅节点，不能添加外部入口", ErrExtEntryTargetNotRelay)
		}
		inb, err := getInboundTx(ctx, tx, landingID)
		if err != nil {
			return 0, 0, err
		}
		relayNode, err := getNodeTx(ctx, tx, f.NodeID)
		if err != nil {
			return 0, 0, err
		}
		sp := f.PortSpan
		if sp < 1 {
			sp = 1
		}
		landingInb = inb
		targetFullSpan = sp
		targetNode = relayNode
		targetListen = f.Port
		targetPublic = f.PublicPort
		sameErrMsg = "外部地址与端口和该中转节点完全相同，无需添加外部入口"
	}

	effectiveSpan := targetFullSpan
	checkSameAsTarget := true
	if boundUID != nil {
		var existsUID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ?`, *boundUID).Scan(&existsUID); errors.Is(err, sql.ErrNoRows) {
			return 0, 0, fmt.Errorf("%w: 指定用户不存在", ErrExtEntryUserNotFound)
		} else if err != nil {
			return 0, 0, fmt.Errorf("store: check ext_entry user %d: %w", *boundUID, err)
		}
		effectiveSpan = 1

		rangeStart, rangeEnd, _, isRange := RelayInboundPortRange(landingInb)
		if !isRange {
			if !allowUnassignedBoundUser {
				return 0, 0, fmt.Errorf("%w: 只有端口段入站（如 Snell、SS2022 ChaCha20）才支持绑定单个用户", ErrExtEntryInvalid)
			}
			checkSameAsTarget = false
		} else {
			var userPort int
			err := tx.QueryRowContext(ctx, `SELECT port FROM user_ports WHERE user_id = ? AND inbound_id = ?`, *boundUID, landingInb.ID).Scan(&userPort)
			if errors.Is(err, sql.ErrNoRows) {
				if !allowUnassignedBoundUser {
					return 0, 0, fmt.Errorf("%w: 该用户尚未分配到此入站的端口", ErrExtEntryInvalid)
				}
				checkSameAsTarget = false
			} else if err != nil {
				return 0, 0, fmt.Errorf("store: query user_port for user %d inbound %d: %w", *boundUID, landingInb.ID, err)
			} else if userPort < rangeStart || userPort > rangeEnd {
				if !allowUnassignedBoundUser {
					return 0, 0, fmt.Errorf("%w: 该用户尚未分配到此入站的端口", ErrExtEntryInvalid)
				}
				checkSameAsTarget = false
			} else {
				offset := userPort - rangeStart
				if hasFwd && offset >= targetFullSpan {
					if !allowUnassignedBoundUser {
						return 0, 0, fmt.Errorf("%w: 该用户端口超出转发端口段范围", ErrExtEntryInvalid)
					}
					checkSameAsTarget = false
				} else if hasInb {
					targetListen = userPort
					if targetPublic > 0 {
						targetPublic = targetPublic + offset
					}
				} else {
					targetListen = targetListen + offset
					if targetPublic > 0 {
						targetPublic = targetPublic + offset
					}
				}
			}
		}
	}

	if port+effectiveSpan-1 > 65535 {
		if hasInb {
			return 0, 0, fmt.Errorf("%w: 端口段 %d-%d 超出 65535 上限（当前入站需要连续 %d 个端口）", ErrExtEntryInvalid, port, port+effectiveSpan-1, effectiveSpan)
		}
		return 0, 0, fmt.Errorf("%w: 端口段 %d-%d 超出 65535 上限（当前转发需要连续 %d 个端口）", ErrExtEntryInvalid, port, port+effectiveSpan-1, effectiveSpan)
	}

	if checkSameAsTarget && (hostEqual(host, targetNode.Address) || hostEqual(host, targetNode.RelayAddress)) &&
		(port == targetListen || (targetPublic > 0 && port == targetPublic)) {
		return 0, 0, fmt.Errorf("%w: %s", ErrExtEntrySameAsTarget, sameErrMsg)
	}

	// 检查同一目标 + 同一 host 下的端口区间重叠（整段与单端口、单端口之间、整段之间）
	newStart := port
	newEnd := port + effectiveSpan - 1
	var (
		overlapRows *sql.Rows
		qerr        error
	)
	if hasInb {
		overlapRows, qerr = tx.QueryContext(ctx,
			`SELECT id, name, port, user_id FROM ext_entries WHERE inbound_id = ? AND lower(host) = lower(?) AND id != ?`,
			*inboundID, host, excludeID,
		)
	} else {
		overlapRows, qerr = tx.QueryContext(ctx,
			`SELECT id, name, port, user_id FROM ext_entries WHERE forward_id = ? AND lower(host) = lower(?) AND id != ?`,
			*forwardID, host, excludeID,
		)
	}
	if qerr != nil {
		return 0, 0, fmt.Errorf("store: check ext_entry port overlap: %w", qerr)
	}
	defer overlapRows.Close()
	for overlapRows.Next() {
		var (
			exID     int64
			exName   string
			exPort   int
			exUserID sql.NullInt64
		)
		if err := overlapRows.Scan(&exID, &exName, &exPort, &exUserID); err != nil {
			return 0, 0, fmt.Errorf("store: scan ext_entry overlap: %w", err)
		}
		exSpan := targetFullSpan
		if exUserID.Valid && exUserID.Int64 > 0 {
			exSpan = 1
		}
		exStart := exPort
		exEnd := exPort + exSpan - 1
		if newStart <= exEnd && exStart <= newEnd {
			return 0, 0, fmt.Errorf("%w: 端口与外部入口「%s」存在重叠", ErrExtEntryDuplicate, exName)
		}
	}
	if err := overlapRows.Err(); err != nil {
		return 0, 0, fmt.Errorf("store: iterate ext_entry overlap: %w", err)
	}

	return landingInb.ID, effectiveSpan, nil
}

// CreateExtEntry 创建一条外部入口并同步生成对应的 external 类型订阅节点。
func (s *Store) CreateExtEntry(ctx context.Context, in ExtEntryInput) (ExtEntry, error) {
	return s.createExtEntryWithOpts(ctx, in, false)
}

func (s *Store) createExtEntryWithOpts(ctx context.Context, in ExtEntryInput, allowUnassignedBoundUser bool) (ExtEntry, error) {
	name, err := ValidateExtEntryName(in.Name)
	if err != nil {
		return ExtEntry{}, err
	}
	host, err := ValidateExtEntryHost(in.Host)
	if err != nil {
		return ExtEntry{}, err
	}
	sourceIPs, err := ValidateExtEntrySourceIPs(in.SourceIPs)
	if err != nil {
		return ExtEntry{}, err
	}
	remark := strings.TrimSpace(in.Remark)
	if utf8.RuneCountInString(remark) > MaxExtEntryRemarkLen {
		return ExtEntry{}, fmt.Errorf("%w: 备注长度不能超过 %d 个字符", ErrExtEntryInvalid, MaxExtEntryRemarkLen)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ExtEntry{}, fmt.Errorf("store: begin create ext_entry: %w", err)
	}
	defer tx.Rollback()

	boundUID := normalizeExtEntryUserID(in.UserID)
	landingInbID, _, err := validateExtEntryTargetTx(ctx, tx, in.InboundID, in.ForwardID, boundUID, host, in.Port, 0, allowUnassignedBoundUser)
	if err != nil {
		return ExtEntry{}, err
	}

	now := Now()
	var inbVal, fwdVal, userVal any
	if in.InboundID != nil && *in.InboundID > 0 {
		inbVal = *in.InboundID
	}
	if in.ForwardID != nil && *in.ForwardID > 0 {
		fwdVal = *in.ForwardID
	}
	if boundUID != nil {
		userVal = *boundUID
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO ext_entries (inbound_id, forward_id, user_id, name, host, port, source_ips, enabled, remark, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inbVal, fwdVal, userVal, name, host, in.Port, sourceIPs, boolToInt(in.Enabled), remark, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return ExtEntry{}, fmt.Errorf("%w: 该目标下已存在相同的外部地址与端口", ErrExtEntryDuplicate)
		}
		return ExtEntry{}, fmt.Errorf("store: insert ext_entry: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ExtEntry{}, fmt.Errorf("store: ext_entry last insert id: %w", err)
	}

	if _, err := ensureExternalSubNodeTx(ctx, tx, landingInbID, id, now); err != nil {
		return ExtEntry{}, err
	}

	created, err := getExtEntryBasicTx(ctx, tx, id)
	if err != nil {
		return ExtEntry{}, err
	}
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ext_entry",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeExtEntrySnapshot(created),
	}); err != nil {
		return ExtEntry{}, err
	}

	if err := tx.Commit(); err != nil {
		return ExtEntry{}, fmt.Errorf("store: commit create ext_entry: %w", err)
	}
	return s.GetExtEntry(ctx, id)
}

// UpdateExtEntry 更新外部入口的名称、地址、端口、转发源 IP、启用状态与备注。
func (s *Store) UpdateExtEntry(ctx context.Context, id int64, in ExtEntryInput) (ExtEntry, error) {
	name, err := ValidateExtEntryName(in.Name)
	if err != nil {
		return ExtEntry{}, err
	}
	host, err := ValidateExtEntryHost(in.Host)
	if err != nil {
		return ExtEntry{}, err
	}
	sourceIPs, err := ValidateExtEntrySourceIPs(in.SourceIPs)
	if err != nil {
		return ExtEntry{}, err
	}
	remark := strings.TrimSpace(in.Remark)
	if utf8.RuneCountInString(remark) > MaxExtEntryRemarkLen {
		return ExtEntry{}, fmt.Errorf("%w: 备注长度不能超过 %d 个字符", ErrExtEntryInvalid, MaxExtEntryRemarkLen)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ExtEntry{}, fmt.Errorf("store: begin update ext_entry %d: %w", id, err)
	}
	defer tx.Rollback()

	existing, err := getExtEntryBasicTx(ctx, tx, id)
	if err != nil {
		return ExtEntry{}, err
	}

	boundUID := normalizeExtEntryUserID(in.UserID)
	allowUnassigned := sameOptInt64Ptr(existing.UserID, boundUID)
	if _, _, err := validateExtEntryTargetTx(ctx, tx, existing.InboundID, existing.ForwardID, boundUID, host, in.Port, id, allowUnassigned); err != nil {
		return ExtEntry{}, err
	}

	now := Now()
	var userVal any
	if boundUID != nil {
		userVal = *boundUID
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE ext_entries
		    SET user_id = ?, name = ?, host = ?, port = ?, source_ips = ?, enabled = ?, remark = ?, updated_at = ?
		  WHERE id = ?`,
		userVal, name, host, in.Port, sourceIPs, boolToInt(in.Enabled), remark, now, id,
	); err != nil {
		if isUniqueErr(err) {
			return ExtEntry{}, fmt.Errorf("%w: 该目标下已存在相同的外部地址与端口", ErrExtEntryDuplicate)
		}
		return ExtEntry{}, fmt.Errorf("store: update ext_entry %d: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sub_nodes SET updated_at = ? WHERE kind = ? AND ext_entry_id = ?`,
		now, SubNodeKindExternal, id,
	); err != nil {
		return ExtEntry{}, fmt.Errorf("store: touch external sub_node %d: %w", id, err)
	}

	updated, err := getExtEntryBasicTx(ctx, tx, id)
	if err != nil {
		return ExtEntry{}, err
	}
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ext_entry",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: updated.Name,
		Action:     HistoryActionUpdate,
		Before:     makeExtEntrySnapshot(existing),
		After:      makeExtEntrySnapshot(updated),
	}); err != nil {
		return ExtEntry{}, err
	}

	if err := tx.Commit(); err != nil {
		return ExtEntry{}, fmt.Errorf("store: commit update ext_entry %d: %w", id, err)
	}
	return s.GetExtEntry(ctx, id)
}

// DeleteExtEntry 删除外部入口及其级联的订阅节点；若曾被套餐引用，同步受影响套餐历史、落地入站 user_ports 与节点 revision。
func (s *Store) DeleteExtEntry(ctx context.Context, id int64) (ExtEntry, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ExtEntry{}, nil, fmt.Errorf("store: begin delete ext_entry %d: %w", id, err)
	}
	defer tx.Rollback()

	existing, err := getExtEntryBasicTx(ctx, tx, id)
	if err != nil {
		return ExtEntry{}, nil, err
	}

	var subNodeID, landingInbID int64
	_ = tx.QueryRowContext(ctx,
		`SELECT id, inbound_id FROM sub_nodes WHERE kind = ? AND ext_entry_id = ?`,
		SubNodeKindExternal, id,
	).Scan(&subNodeID, &landingInbID)

	var affectedPlanIDs []int64
	if subNodeID > 0 {
		rows, err := tx.QueryContext(ctx,
			`SELECT plan_id FROM plan_sub_nodes WHERE sub_node_id = ? ORDER BY plan_id ASC`,
			subNodeID,
		)
		if err != nil {
			return ExtEntry{}, nil, fmt.Errorf("store: query plans referencing ext_entry %d: %w", id, err)
		}
		for rows.Next() {
			var pid int64
			if err := rows.Scan(&pid); err != nil {
				rows.Close()
				return ExtEntry{}, nil, err
			}
			affectedPlanIDs = append(affectedPlanIDs, pid)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return ExtEntry{}, nil, err
		}
		rows.Close()
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM ext_entries WHERE id = ?`, id)
	if err != nil {
		return ExtEntry{}, nil, fmt.Errorf("store: delete ext_entry %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ExtEntry{}, nil, ErrNotFound
	}

	now := Now()
	affectedNodeSet := make(map[int64]bool)
	if len(affectedPlanIDs) > 0 {
		for _, pid := range affectedPlanIDs {
			inbIDs, err := s.derivePlanInboundIDsTx(ctx, tx, pid)
			if err != nil {
				return ExtEntry{}, nil, err
			}
			if err := recordPlanInboundsHistoryTx(ctx, tx, pid, inbIDs, now); err != nil {
				return ExtEntry{}, nil, err
			}
		}
		if landingInbID > 0 {
			if inb, ierr := getInboundTx(ctx, tx, landingInbID); ierr == nil {
				affectedNodeSet[inb.NodeID] = true
			}
			changed, err := syncInboundUserPortsWithDiffTx(ctx, tx, landingInbID)
			if err != nil {
				return ExtEntry{}, nil, err
			}
			if changed {
				relNodes, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, []int64{landingInbID}, now)
				if err != nil {
					return ExtEntry{}, nil, err
				}
				for _, nid := range relNodes {
					affectedNodeSet[nid] = true
				}
			}
		}
	}

	affectedNodes := sortedKeys(affectedNodeSet)
	if len(affectedNodes) > 0 {
		if _, err := bumpNodesRevisionTx(ctx, tx, affectedNodes, now); err != nil {
			return ExtEntry{}, nil, err
		}
	}

	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ext_entry",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: existing.Name,
		Action:     HistoryActionDelete,
		Before:     makeExtEntrySnapshot(existing),
	}); err != nil {
		return ExtEntry{}, nil, err
	}

	if err := tx.Commit(); err != nil {
		return ExtEntry{}, nil, fmt.Errorf("store: commit delete ext_entry %d: %w", id, err)
	}
	return existing, affectedNodes, nil
}

// RestoreExtEntryFromSnapshot 从配置历史快照恢复（更新已有或按原目标重建）外部入口。
func (s *Store) RestoreExtEntryFromSnapshot(ctx context.Context, id int64, snap ExtEntrySnapshot) (ExtEntry, bool, error) {
	in := ExtEntryInput{
		InboundID: snap.InboundID,
		ForwardID: snap.ForwardID,
		UserID:    snap.UserID,
		Name:      snap.Name,
		Host:      snap.Host,
		Port:      snap.Port,
		SourceIPs: snap.SourceIPs,
		Enabled:   snap.Enabled,
		Remark:    snap.Remark,
	}
	if _, err := s.GetExtEntry(ctx, id); err == nil {
		updated, err := s.UpdateExtEntry(ctx, id, in)
		return updated, false, err
	} else if !errors.Is(err, ErrNotFound) {
		return ExtEntry{}, false, err
	}
	created, err := s.createExtEntryWithOpts(ctx, in, true)
	return created, true, err
}

func getExtEntryBasicTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id int64) (ExtEntry, error) {
	var e ExtEntry
	var inbID, fwdID, userID sql.NullInt64
	var enabled int
	err := q.QueryRowContext(ctx,
		`SELECT id, inbound_id, forward_id, user_id, name, host, port, source_ips, enabled, remark, created_at, updated_at
		   FROM ext_entries WHERE id = ?`, id,
	).Scan(&e.ID, &inbID, &fwdID, &userID, &e.Name, &e.Host, &e.Port, &e.SourceIPs, &enabled, &e.Remark, &e.CreatedAt, &e.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ExtEntry{}, ErrNotFound
	}
	if err != nil {
		return ExtEntry{}, fmt.Errorf("store: get ext_entry %d: %w", id, err)
	}
	if inbID.Valid {
		v := inbID.Int64
		e.InboundID = &v
	}
	if fwdID.Valid {
		v := fwdID.Int64
		e.ForwardID = &v
	}
	if userID.Valid {
		v := userID.Int64
		e.UserID = &v
	}
	e.Enabled = enabled != 0
	return e, nil
}

func (s *Store) enrichExtEntries(ctx context.Context, list []ExtEntry) ([]ExtEntry, error) {
	if len(list) == 0 {
		return list, nil
	}
	chains, err := s.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	nodeByID := make(map[int64]Node, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	// 批量查入站、转发、sub_nodes
	inbs, err := s.ListAllInbounds(ctx, 0, "")
	if err != nil {
		return nil, err
	}
	inbByID := make(map[int64]Inbound, len(inbs))
	for _, i := range inbs {
		inbByID[i.ID] = i
	}
	fwds, err := s.ListForwardsByFilter(ctx, 0)
	if err != nil {
		return nil, err
	}
	fwdByID := make(map[int64]Forward, len(fwds))
	for _, f := range fwds {
		fwdByID[f.ID] = f
	}

	subNodeByExtID := make(map[int64]int64)
	snRows, err := s.DB.QueryContext(ctx,
		`SELECT id, ext_entry_id FROM sub_nodes WHERE kind = ? AND ext_entry_id IS NOT NULL`,
		SubNodeKindExternal,
	)
	if err != nil {
		return nil, fmt.Errorf("store: load external sub_node ids: %w", err)
	}
	for snRows.Next() {
		var snID, eeID int64
		if err := snRows.Scan(&snID, &eeID); err != nil {
			snRows.Close()
			return nil, err
		}
		subNodeByExtID[eeID] = snID
	}
	if err := snRows.Err(); err != nil {
		snRows.Close()
		return nil, err
	}
	snRows.Close()

	// 若存在绑定用户的外部入口，批量查用户名与 user_ports（无 N+1）
	hasBoundUser := false
	for i := range list {
		if list[i].UserID != nil && *list[i].UserID > 0 {
			hasBoundUser = true
			break
		}
	}
	var (
		userNameByID     map[int64]string
		userPortByInbUsr map[int64]map[int64]int
	)
	if hasBoundUser {
		uRows, err := s.ListUserIDNames(ctx)
		if err != nil {
			return nil, err
		}
		userNameByID = make(map[int64]string, len(uRows))
		for _, u := range uRows {
			userNameByID[u.ID] = u.Name
		}
		allPorts, err := s.ListAllUserPorts(ctx)
		if err != nil {
			return nil, err
		}
		userPortByInbUsr = make(map[int64]map[int64]int)
		for _, up := range allPorts {
			if userPortByInbUsr[up.InboundID] == nil {
				userPortByInbUsr[up.InboundID] = make(map[int64]int)
			}
			userPortByInbUsr[up.InboundID][up.UserID] = up.Port
		}
	}

	for i := range list {
		e := &list[i]
		e.SubNodeID = subNodeByExtID[e.ID]
		e.PortSpan = 1
		var (
			landingIsRange bool
			landingStart   int
			landingEnd     int
			targetFwdSpan  int
			targetInbPub   int
			targetFwdBase  int
			targetFwdPub   int
		)
		if e.InboundID != nil && *e.InboundID > 0 {
			if inb, ok := inbByID[*e.InboundID]; ok {
				e.LandingInboundID = inb.ID
				e.LandingInboundName = inb.Name
				if e.LandingInboundName == "" {
					e.LandingInboundName = inb.Tag
				}
				e.LandingInboundProtocol = inb.Protocol
				start, end, span, isRange := RelayInboundPortRange(inb)
				landingIsRange = isRange
				landingStart = start
				landingEnd = end
				targetInbPub = inb.PublicPort
				if isRange {
					e.LandingInboundPort = start
					e.LandingInboundPortEnd = end
					e.TargetListenPort = start
					e.TargetPublicPort = inb.PublicPort
					e.PortSpan = span
				} else {
					e.LandingInboundPort = inb.Port
					e.TargetListenPort = inb.Port
					e.TargetPublicPort = inb.PublicPort
				}
				if netName, nerr := NormalizeRelayNetwork(inb, ""); nerr == nil {
					e.TargetNetwork = netName
				}
				if ln, ok := nodeByID[inb.NodeID]; ok {
					e.LandingNodeID = ln.ID
					e.LandingNodeName = ln.Name
					e.TargetNodeID = ln.ID
					e.TargetNodeName = ln.Name
					e.TargetNodeAddress = ln.Address
					e.TargetNodeRelayAddress = ln.RelayAddress
					e.TargetNodeReportedIPv4 = ln.ReportedIPv4
					e.TargetNodeReportedIPv6 = ln.ReportedIPv6
					e.EffectiveEnabled = e.Enabled && inb.Enabled && ln.Enabled
				}
			}
		} else if e.ForwardID != nil && *e.ForwardID > 0 {
			if f, ok := fwdByID[*e.ForwardID]; ok {
				e.TargetForwardName = f.Name
				e.TargetListenPort = f.Port
				e.TargetPublicPort = f.PublicPort
				e.TargetNetwork = f.Network
				targetFwdBase = f.Port
				targetFwdPub = f.PublicPort
				targetFwdSpan = f.PortSpan
				if targetFwdSpan < 1 {
					targetFwdSpan = 1
				}
				if f.PortSpan > 1 {
					e.PortSpan = f.PortSpan
				}
				if rn, ok := nodeByID[f.NodeID]; ok {
					e.TargetNodeID = rn.ID
					e.TargetNodeName = rn.Name
					e.TargetNodeAddress = rn.Address
					e.TargetNodeRelayAddress = rn.RelayAddress
					e.TargetNodeReportedIPv4 = rn.ReportedIPv4
					e.TargetNodeReportedIPv6 = rn.ReportedIPv6
				}
				if ch, ok := chains[f.ID]; ok {
					e.LandingInboundID = ch.LandingInbound.ID
					e.LandingInboundName = ch.LandingInbound.Name
					if e.LandingInboundName == "" {
						e.LandingInboundName = ch.LandingInbound.Tag
					}
					e.LandingInboundProtocol = ch.LandingInbound.Protocol
					if start, end, _, isRange := RelayInboundPortRange(ch.LandingInbound); isRange {
						landingIsRange = true
						landingStart = start
						landingEnd = end
						e.LandingInboundPort = start
						e.LandingInboundPortEnd = end
					} else {
						e.LandingInboundPort = ch.LandingInbound.Port
					}
					e.LandingNodeID = ch.LandingNode.ID
					e.LandingNodeName = ch.LandingNode.Name
					e.EffectiveEnabled = e.Enabled && ch.EffectiveEnabled
					e.Chain = append([]ChainHop(nil), ch.Hops...)
				}
			}
		}

		// 绑定单个用户时：port_span=1, port_end=port，按该用户在落地入站的当前端口换算直接目标端口
		if e.UserID != nil && *e.UserID > 0 {
			e.UserName = userNameByID[*e.UserID]
			e.PortSpan = 1
			if !landingIsRange {
				// 落地入站已改为非端口段协议/加密方式 → 不生效，避免错误输出
				e.UserPort = 0
				e.UserPortUnassigned = true
				e.EffectiveEnabled = false
			} else {
				up := userPortByInbUsr[e.LandingInboundID][*e.UserID]
				if up < landingStart || up > landingEnd {
					e.UserPort = 0
					e.UserPortUnassigned = true
					e.EffectiveEnabled = false
				} else {
					offset := up - landingStart
					e.UserPort = up
					if e.InboundID != nil && *e.InboundID > 0 {
						e.UserPortUnassigned = false
						e.TargetListenPort = up
						if targetInbPub > 0 {
							mappedPub := targetInbPub + offset
							if mappedPub <= 65535 {
								e.TargetPublicPort = mappedPub
							}
						}
					} else if e.ForwardID != nil && *e.ForwardID > 0 {
						if offset >= targetFwdSpan {
							e.UserPortUnassigned = true
							e.EffectiveEnabled = false
						} else {
							e.UserPortUnassigned = false
							e.TargetListenPort = targetFwdBase + offset
							if targetFwdPub > 0 {
								mappedPub := targetFwdPub + offset
								if mappedPub <= 65535 {
									e.TargetPublicPort = mappedPub
								}
							}
						}
					}
				}
			}
		}

		if e.PortSpan > 1 {
			endPort := e.Port + e.PortSpan - 1
			if endPort > 65535 {
				endPort = 65535
			}
			e.PortEnd = endPort
		} else {
			e.PortEnd = e.Port
		}
	}
	return list, nil
}

// GetExtEntry 按 ID 查询单条外部入口（含关联摘要）。
func (s *Store) GetExtEntry(ctx context.Context, id int64) (ExtEntry, error) {
	e, err := getExtEntryBasicTx(ctx, s.DB, id)
	if err != nil {
		return ExtEntry{}, err
	}
	list, err := s.enrichExtEntries(ctx, []ExtEntry{e})
	if err != nil {
		return ExtEntry{}, err
	}
	return list[0], nil
}

// ListExtEntries 列出全部外部入口（按 id ASC）。
func (s *Store) ListExtEntries(ctx context.Context) ([]ExtEntry, error) {
	entries, err := s.ListExtEntryRows(ctx)
	if err != nil {
		return nil, err
	}
	return s.enrichExtEntries(ctx, entries)
}

// ListExtEntryRows includes disabled entries without joining subscriptions,
// users or route chains. Source classification only needs host and source IPs.
func (s *Store) ListExtEntryRows(ctx context.Context) ([]ExtEntry, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, inbound_id, forward_id, user_id, name, host, port, source_ips, enabled, remark, created_at, updated_at
		   FROM ext_entries
		  ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list ext_entries: %w", err)
	}
	defer rows.Close()
	out := make([]ExtEntry, 0)
	for rows.Next() {
		var e ExtEntry
		var inbID, fwdID, userID sql.NullInt64
		var enabled int
		if err := rows.Scan(&e.ID, &inbID, &fwdID, &userID, &e.Name, &e.Host, &e.Port, &e.SourceIPs, &enabled, &e.Remark, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: scan ext_entry: %w", err)
		}
		if inbID.Valid {
			v := inbID.Int64
			e.InboundID = &v
		}
		if fwdID.Valid {
			v := fwdID.Int64
			e.ForwardID = &v
		}
		if userID.Valid {
			v := userID.Int64
			e.UserID = &v
		}
		e.Enabled = enabled != 0
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListExtEntriesByInbound 列出落地到指定入站的全部外部入口（含直接指向该入站及经中转转发链路到达该入站的外部入口）。
func (s *Store) ListExtEntriesByInbound(ctx context.Context, inboundID int64) ([]ExtEntry, error) {
	all, err := s.ListExtEntries(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ExtEntry, 0)
	for _, e := range all {
		if e.LandingInboundID == inboundID || (e.InboundID != nil && *e.InboundID == inboundID) {
			out = append(out, e)
		}
	}
	return out, nil
}

// ListExtEntriesByForward 列出直接指向指定中转转发的全部外部入口。
func (s *Store) ListExtEntriesByForward(ctx context.Context, forwardID int64) ([]ExtEntry, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, inbound_id, forward_id, user_id, name, host, port, source_ips, enabled, remark, created_at, updated_at
		   FROM ext_entries
		  WHERE forward_id = ?
		  ORDER BY id ASC`,
		forwardID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list ext_entries by forward %d: %w", forwardID, err)
	}
	defer rows.Close()
	out := make([]ExtEntry, 0)
	for rows.Next() {
		var e ExtEntry
		var inbID, fwdID, userID sql.NullInt64
		var enabled int
		if err := rows.Scan(&e.ID, &inbID, &fwdID, &userID, &e.Name, &e.Host, &e.Port, &e.SourceIPs, &enabled, &e.Remark, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: scan ext_entry: %w", err)
		}
		if inbID.Valid {
			v := inbID.Int64
			e.InboundID = &v
		}
		if fwdID.Valid {
			v := fwdID.Int64
			e.ForwardID = &v
		}
		if userID.Valid {
			v := userID.Int64
			e.UserID = &v
		}
		e.Enabled = enabled != 0
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.enrichExtEntries(ctx, out)
}

// ListExtEntriesForInbounds 供订阅生成器批量查询指定落地入站列表的全部外部入口。
func (s *Store) ListExtEntriesForInbounds(ctx context.Context, inboundIDs []int64) (map[int64][]ExtEntrySub, error) {
	out := make(map[int64][]ExtEntrySub)
	if len(inboundIDs) == 0 {
		return out, nil
	}
	want := make(map[int64]bool, len(inboundIDs))
	for _, id := range inboundIDs {
		want[id] = true
	}

	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, inbound_id, forward_id, user_id, name, host, port, enabled
		   FROM ext_entries
		  ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list ext_entries for sub: %w", err)
	}
	type rawRow struct {
		id      int64
		inbID   *int64
		fwdID   *int64
		userID  *int64
		name    string
		host    string
		port    int
		enabled bool
	}
	var rawList []rawRow
	for rows.Next() {
		var r rawRow
		var inbID, fwdID, userID sql.NullInt64
		var enabled int
		if err := rows.Scan(&r.id, &inbID, &fwdID, &userID, &r.name, &r.host, &r.port, &enabled); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan ext_entry for sub: %w", err)
		}
		if inbID.Valid {
			v := inbID.Int64
			r.inbID = &v
		}
		if fwdID.Valid {
			v := fwdID.Int64
			r.fwdID = &v
		}
		if userID.Valid {
			v := userID.Int64
			r.userID = &v
		}
		r.enabled = enabled != 0
		rawList = append(rawList, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(rawList) == 0 {
		return out, nil
	}

	var chains map[int64]ForwardChain
	var fwdSpans map[int64]int
	var nodeAddrs map[int64]Node
	hasFwdEntries := false
	for _, r := range rawList {
		if r.fwdID != nil {
			hasFwdEntries = true
			break
		}
	}
	if hasFwdEntries {
		chains, err = s.ResolveForwardChainsBatch(ctx)
		if err != nil {
			return nil, err
		}
		fwds, err := s.ListForwardsByFilter(ctx, 0)
		if err != nil {
			return nil, err
		}
		fwdSpans = make(map[int64]int, len(fwds))
		for _, f := range fwds {
			sp := f.PortSpan
			if sp < 1 {
				sp = 1
			}
			fwdSpans[f.ID] = sp
		}
		nodes, err := s.ListNodes(ctx)
		if err != nil {
			return nil, err
		}
		nodeAddrs = make(map[int64]Node, len(nodes))
		for _, n := range nodes {
			nodeAddrs[n.ID] = n
		}
	}

	for _, r := range rawList {
		if r.inbID != nil {
			if !want[*r.inbID] {
				continue
			}
			out[*r.inbID] = append(out[*r.inbID], ExtEntrySub{
				ID:               r.id,
				InboundID:        r.inbID,
				UserID:           r.userID,
				LandingInboundID: *r.inbID,
				Name:             r.name,
				Host:             r.host,
				Port:             r.port,
				Enabled:          r.enabled,
				EffectiveEnabled: r.enabled,
			})
			continue
		}
		if r.fwdID != nil {
			ch, ok := chains[*r.fwdID]
			if !ok || !want[ch.LandingInbound.ID] {
				continue
			}
			stripSet := make(map[string]struct{})
			addStrip := func(addr string) {
				addr = strings.TrimSpace(addr)
				if addr != "" {
					stripSet[addr] = struct{}{}
				}
			}
			addStrip(ch.LandingNode.Address)
			addStrip(ch.LandingNode.RelayAddress)
			for _, h := range ch.Hops {
				if n, ok := nodeAddrs[h.NodeID]; ok {
					addStrip(n.Address)
					addStrip(n.RelayAddress)
				}
			}
			stripAddrs := make([]string, 0, len(stripSet))
			for a := range stripSet {
				stripAddrs = append(stripAddrs, a)
			}
			sort.Strings(stripAddrs)
			out[ch.LandingInbound.ID] = append(out[ch.LandingInbound.ID], ExtEntrySub{
				ID:               r.id,
				ForwardID:        r.fwdID,
				UserID:           r.userID,
				LandingInboundID: ch.LandingInbound.ID,
				Name:             r.name,
				Host:             r.host,
				Port:             r.port,
				Enabled:          r.enabled,
				EffectiveEnabled: r.enabled && ch.EffectiveEnabled,
				PortSpan:         fwdSpans[*r.fwdID],
				StripAddrs:       stripAddrs,
			})
		}
	}
	return out, nil
}

// ListEnabledExtEntrySourceIPs 返回所有启用中的外部入口及其实际指向的目标服务器 ID 和来源 IP 列表。
func (s *Store) ListEnabledExtEntrySourceIPs(ctx context.Context) ([]ExtEntrySourceIPs, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT ee.id, ee.name, ee.host, ee.source_ips,
		        COALESCE(i.node_id, f.node_id, 0) AS target_node_id
		   FROM ext_entries ee
		   LEFT JOIN inbounds i ON i.id = ee.inbound_id
		   LEFT JOIN forwards f ON f.id = ee.forward_id
		  WHERE ee.enabled = 1
		  ORDER BY ee.id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled ext_entry source ips: %w", err)
	}
	defer rows.Close()
	out := make([]ExtEntrySourceIPs, 0)
	for rows.Next() {
		var item ExtEntrySourceIPs
		var rawSourceIPs string
		if err := rows.Scan(&item.EntryID, &item.EntryName, &item.Host, &rawSourceIPs, &item.TargetNodeID); err != nil {
			return nil, fmt.Errorf("store: scan ext_entry source ips: %w", err)
		}
		if item.TargetNodeID <= 0 {
			continue
		}
		item.SourceIPs = ParseEgressIPs(rawSourceIPs)
		out = append(out, item)
	}
	return out, rows.Err()
}

// CountExtEntriesByInboundIDs 批量统计每个入站关联的外部入口数量（含直接指向该入站及经中转转发指向该入站，删除入站时均会级联删除）。
func (s *Store) CountExtEntriesByInboundIDs(ctx context.Context) (map[int64]int, error) {
	all, err := s.ListExtEntries(ctx)
	if err != nil {
		return nil, err
	}
	counts := make(map[int64]int)
	for _, e := range all {
		if e.InboundID != nil && *e.InboundID > 0 {
			counts[*e.InboundID]++
		} else if e.LandingInboundID > 0 {
			counts[e.LandingInboundID]++
		}
	}
	return counts, nil
}

// CountExtEntriesByForwardIDs 批量统计每条转发直接关联的外部入口数量（删除转发时会级联删除）。
func (s *Store) CountExtEntriesByForwardIDs(ctx context.Context) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT forward_id, COUNT(*) FROM ext_entries WHERE forward_id IS NOT NULL GROUP BY forward_id`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: count ext_entries by forward: %w", err)
	}
	defer rows.Close()
	counts := make(map[int64]int)
	for rows.Next() {
		var fid int64
		var cnt int
		if err := rows.Scan(&fid, &cnt); err != nil {
			return nil, err
		}
		counts[fid] = cnt
	}
	return counts, rows.Err()
}
