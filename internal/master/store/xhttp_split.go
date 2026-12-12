package store

import (
	"context"
	"crypto/ecdh"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

var (
	// ErrInboundInUse 表示该入站正在被其他入站（如 #12 XHTTP 上下行分离）引用，禁止删除或停用。
	ErrInboundInUse = errors.New("store: inbound is in use")
	// ErrSplitInvalid 表示 XHTTP 上下行分离配置不合法。
	ErrSplitInvalid = errors.New("store: invalid xhttp split configuration")
)

// InboundRef 是引用方入站的简要标识。
type InboundRef struct {
	ID  int64  `json:"id"`
	Tag string `json:"tag"`
}

// InboundInUseError 携带引用该入站的 XHTTP 入站列表，供 HTTP 层返回 409 inbound_in_use。
type InboundInUseError struct {
	InboundID int64
	Refs      []InboundRef
}

func (e *InboundInUseError) Error() string {
	tags := make([]string, 0, len(e.Refs))
	for _, r := range e.Refs {
		tags = append(tags, r.Tag)
	}
	return fmt.Sprintf("inbound %d is referenced by xhttp split inbound(s): %s", e.InboundID, strings.Join(tags, ", "))
}

func (e *InboundInUseError) Unwrap() error { return ErrInboundInUse }

// XHTTPSplit 记录 #12 XHTTP 上下行分离的订阅侧绑定关系。
type XHTTPSplit struct {
	InboundID          int64  `json:"inbound_id"`
	DownloadInboundID  int64  `json:"download_inbound_id"`
	DownloadInboundTag string `json:"download_inbound_tag,omitempty"`
	CDNHost            string `json:"cdn_host"`
	CDNPort            int    `json:"cdn_port"`
	DownloadHost       string `json:"download_host,omitempty"`
	CreatedAt          int64  `json:"created_at"`
	UpdatedAt          int64  `json:"updated_at"`
}

// XHTTPSplitUpdate 用于更新入站时区分「未传（不修改）」「显式清空（解绑）」「绑定/更新」。
type XHTTPSplitUpdate struct {
	Set   bool
	Split *XHTTPSplit
}

// XHTTPSplitDetail 返回 XHTTP 上下行分离关系及下行 REALITY 入站的最新实时参数（供 M7 订阅生成器使用）。
type XHTTPSplitDetail struct {
	Split               XHTTPSplit
	DownloadInbound     Inbound // 实时读取的完整下行 REALITY 入站（含最新 Port、SettingsJSON、Enabled 等）
	DownloadPublicKey   string  // 从 DownloadInbound 的 REALITY private_key 实时派生
	DownloadNodeAddress string  // 节点默认 address（当 Split.DownloadHost 为空时使用）
}

// IsLoopbackListen 判断入站 listen 字段是否为回环地址。
func IsLoopbackListen(listen string) bool {
	s := strings.TrimSpace(listen)
	if s == "" {
		return false
	}
	if strings.EqualFold(s, "localhost") {
		return true
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.IsLoopback()
}

func isPlaintextXHTTPInbound(protocol, settingsJSON string) (path string, ok bool) {
	if protocol != wire.ProtoVLESS {
		return "", false
	}
	var vs wire.VLESSSettings
	if json.Unmarshal([]byte(settingsJSON), &vs) != nil {
		return "", false
	}
	if vs.Transport.Type != "xhttp" {
		return "", false
	}
	if vs.Security.Type != "" && vs.Security.Type != "none" {
		return "", false
	}
	p := strings.TrimSpace(vs.Transport.Path)
	if p == "" {
		p = "/"
	}
	return p, true
}

func isValidSplitDownloadTarget(protocol, settingsJSON string) bool {
	if protocol != wire.ProtoVLESS {
		return false
	}
	var vs wire.VLESSSettings
	if json.Unmarshal([]byte(settingsJSON), &vs) != nil {
		return false
	}
	if vs.Transport.Type != "" && vs.Transport.Type != "tcp" {
		return false
	}
	if vs.Security.Type != "reality" || vs.Security.Reality == nil {
		return false
	}
	if vs.Decryption != "" && vs.Decryption != "none" {
		return false
	}
	return true
}

func expectedSplitFallback(listen string, port int, _ string) wire.FallbackRule {
	host := "127.0.0.1"
	s := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(listen), "]"), "[")
	if addr, err := netip.ParseAddr(s); err == nil && addr.IsLoopback() && addr.Is6() {
		host = "::1"
	}
	// Xray-core REALITY 服务端回落时 NegotiatedProtocol 为空字符串，且 vless/inbound 对
	// HTTP/2 (PRI * HTTP/2.0) 跳过 path 匹配；因此自动补上的回落规则使用空 alpn 与空 path
	// 作为默认回落（仅通过 REALITY 握手鉴权的连接才会进入此处），xver=2 透传真实客户端 IP，
	// 实际路径由 XHTTP listener 校验。
	return wire.FallbackRule{
		ALPN: "",
		Path: "",
		Dest: net.JoinHostPort(host, strconv.Itoa(port)),
		Xver: 2,
	}
}

func deriveRealityPubKey(settingsJSON string) string {
	var vs wire.VLESSSettings
	if json.Unmarshal([]byte(settingsJSON), &vs) != nil || vs.Security.Reality == nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(vs.Security.Reality.PrivateKey))
	if err != nil || len(raw) != 32 {
		return ""
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

const xhttpSplitColumns = `s.inbound_id, s.download_inbound_id, d.tag, s.cdn_host, s.cdn_port, s.download_host, s.created_at, s.updated_at`

func scanXHTTPSplit(scan func(dest ...any) error) (XHTTPSplit, error) {
	var sp XHTTPSplit
	if err := scan(&sp.InboundID, &sp.DownloadInboundID, &sp.DownloadInboundTag, &sp.CDNHost, &sp.CDNPort, &sp.DownloadHost, &sp.CreatedAt, &sp.UpdatedAt); err != nil {
		return XHTTPSplit{}, err
	}
	return sp, nil
}

// GetXHTTPSplit 查询单个入站的 XHTTP 上下行分离配置。
func (s *Store) GetXHTTPSplit(ctx context.Context, inboundID int64) (XHTTPSplit, error) {
	sp, err := scanXHTTPSplit(s.DB.QueryRowContext(ctx,
		`SELECT `+xhttpSplitColumns+`
		   FROM inbound_xhttp_splits s
		   JOIN inbounds d ON d.id = s.download_inbound_id
		  WHERE s.inbound_id = ?`,
		inboundID,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return XHTTPSplit{}, ErrNotFound
	}
	if err != nil {
		return XHTTPSplit{}, fmt.Errorf("store: get xhttp split %d: %w", inboundID, err)
	}
	return sp, nil
}

// ListXHTTPSplitsByInboundIDs 批量查询指定入站 ID 集合的 XHTTP 分离配置（用于列表接口 DTO 填充）。
func (s *Store) ListXHTTPSplitsByInboundIDs(ctx context.Context, inboundIDs []int64) (map[int64]XHTTPSplit, error) {
	out := make(map[int64]XHTTPSplit)
	if len(inboundIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(inboundIDs))
	args := make([]any, len(inboundIDs))
	for i, id := range inboundIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+xhttpSplitColumns+`
		   FROM inbound_xhttp_splits s
		   JOIN inbounds d ON d.id = s.download_inbound_id
		  WHERE s.inbound_id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list xhttp splits: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		sp, err := scanXHTTPSplit(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan xhttp split: %w", err)
		}
		out[sp.InboundID] = sp
	}
	return out, rows.Err()
}

// GetXHTTPSplitDetail 查询单个 XHTTP 入站的分离关系及下行 REALITY 入站的最新实时参数（供 M7 订阅生成器使用）。
func (s *Store) GetXHTTPSplitDetail(ctx context.Context, inboundID int64) (XHTTPSplitDetail, error) {
	m, err := s.ListXHTTPSplitDetails(ctx, []int64{inboundID})
	if err != nil {
		return XHTTPSplitDetail{}, err
	}
	d, ok := m[inboundID]
	if !ok {
		return XHTTPSplitDetail{}, ErrNotFound
	}
	return d, nil
}

// ListXHTTPSplitDetails 批量查询 XHTTP 分离关系及下行 REALITY 入站的最新实时参数（供 M7 订阅生成器使用）。
// 若 inboundIDs 为空，则返回全部已配置的分离关系。
func (s *Store) ListXHTTPSplitDetails(ctx context.Context, inboundIDs []int64) (map[int64]XHTTPSplitDetail, error) {
	query := `SELECT s.inbound_id, s.download_inbound_id, s.cdn_host, s.cdn_port, s.download_host, s.created_at, s.updated_at,
	                 d.id, d.node_id, n.name, n.address, d.tag, d.protocol, d.listen, d.port, d.settings_json,
	                 d.access_log, d.all_users, d.enabled, d.sort, d.created_at, d.updated_at
	            FROM inbound_xhttp_splits s
	            JOIN inbounds d ON d.id = s.download_inbound_id
	            JOIN nodes n ON n.id = d.node_id`
	var args []any
	if len(inboundIDs) > 0 {
		placeholders := make([]string, len(inboundIDs))
		args = make([]any, len(inboundIDs))
		for i, id := range inboundIDs {
			placeholders[i] = "?"
			args[i] = id
		}
		query += ` WHERE s.inbound_id IN (` + strings.Join(placeholders, ",") + `)`
	}
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list xhttp split details: %w", err)
	}
	defer rows.Close()
	out := make(map[int64]XHTTPSplitDetail)
	for rows.Next() {
		var sp XHTTPSplit
		var d Inbound
		var nodeAddr string
		var accessLog, allUsers, enabled int
		if err := rows.Scan(
			&sp.InboundID, &sp.DownloadInboundID, &sp.CDNHost, &sp.CDNPort, &sp.DownloadHost, &sp.CreatedAt, &sp.UpdatedAt,
			&d.ID, &d.NodeID, &d.NodeName, &nodeAddr, &d.Tag, &d.Protocol, &d.Listen, &d.Port, &d.SettingsJSON,
			&accessLog, &allUsers, &enabled, &d.Sort, &d.CreatedAt, &d.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan xhttp split detail: %w", err)
		}
		d.AccessLog = accessLog != 0
		d.AllUsers = allUsers != 0
		d.Enabled = enabled != 0
		d.CertID = ExtractCertIDFromSettings(d.Protocol, d.SettingsJSON)
		sp.DownloadInboundTag = d.Tag
		out[sp.InboundID] = XHTTPSplitDetail{
			Split:               sp,
			DownloadInbound:     d,
			DownloadPublicKey:   deriveRealityPubKey(d.SettingsJSON),
			DownloadNodeAddress: nodeAddr,
		}
	}
	return out, rows.Err()
}

// checkInboundNotReferencedBySplitTx 显式检查该入站是否被其他 XHTTP 上下行分离入站引用。
func checkInboundNotReferencedBySplitTx(ctx context.Context, tx *sql.Tx, downloadInboundID int64) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT i.id, i.tag
		   FROM inbound_xhttp_splits s
		   JOIN inbounds i ON i.id = s.inbound_id
		  WHERE s.download_inbound_id = ?
		  ORDER BY i.id ASC`,
		downloadInboundID,
	)
	if err != nil {
		return fmt.Errorf("store: check xhttp split references for inbound %d: %w", downloadInboundID, err)
	}
	defer rows.Close()
	var refs []InboundRef
	for rows.Next() {
		var r InboundRef
		if err := rows.Scan(&r.ID, &r.Tag); err != nil {
			return fmt.Errorf("store: scan xhttp split ref: %w", err)
		}
		refs = append(refs, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(refs) > 0 {
		return &InboundInUseError{InboundID: downloadInboundID, Refs: refs}
	}
	return nil
}

func getXHTTPSplitTx(ctx context.Context, tx *sql.Tx, inboundID int64) (XHTTPSplit, bool, error) {
	var sp XHTTPSplit
	err := tx.QueryRowContext(ctx,
		`SELECT inbound_id, download_inbound_id, cdn_host, cdn_port, download_host, created_at, updated_at
		   FROM inbound_xhttp_splits
		  WHERE inbound_id = ?`,
		inboundID,
	).Scan(&sp.InboundID, &sp.DownloadInboundID, &sp.CDNHost, &sp.CDNPort, &sp.DownloadHost, &sp.CreatedAt, &sp.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return XHTTPSplit{}, false, nil
	}
	if err != nil {
		return XHTTPSplit{}, false, fmt.Errorf("store: get xhttp split tx %d: %w", inboundID, err)
	}
	return sp, true, nil
}

func validateSplitTargetTx(ctx context.Context, tx *sql.Tx, xhttpNodeID, xhttpID, downloadInboundID int64) (Inbound, error) {
	if downloadInboundID <= 0 || downloadInboundID == xhttpID {
		return Inbound{}, fmt.Errorf("%w: invalid download_inbound_id", ErrSplitInvalid)
	}
	dl, err := getInboundTx(ctx, tx, downloadInboundID)
	if errors.Is(err, ErrNotFound) {
		return Inbound{}, fmt.Errorf("%w: download inbound %d not found", ErrSplitInvalid, downloadInboundID)
	}
	if err != nil {
		return Inbound{}, err
	}
	if dl.NodeID != xhttpNodeID {
		return Inbound{}, fmt.Errorf("%w: download inbound must be on the same node", ErrSplitInvalid)
	}
	if !dl.Enabled {
		return Inbound{}, fmt.Errorf("%w: download inbound is disabled", ErrSplitInvalid)
	}
	if !isValidSplitDownloadTarget(dl.Protocol, dl.SettingsJSON) {
		return Inbound{}, fmt.Errorf("%w: download inbound must be vless + tcp + reality (decryption=none)", ErrSplitInvalid)
	}
	return dl, nil
}

// ensureFallbackRuleTx 确保下行 REALITY 入站的 fallbacks 中包含指向 xhttp 端口的规则；
// 若缺失则自动追加，并在同一事务里递增节点 revision。
func ensureFallbackRuleTx(ctx context.Context, tx *sql.Tx, downloadInboundID int64, rule wire.FallbackRule, now int64) error {
	dl, err := getInboundTx(ctx, tx, downloadInboundID)
	if err != nil {
		return err
	}
	var vs wire.VLESSSettings
	if err := json.Unmarshal([]byte(dl.SettingsJSON), &vs); err != nil {
		return fmt.Errorf("store: parse download inbound %d settings: %w", downloadInboundID, err)
	}
	found := false
	changed := false
	for i := range vs.Fallbacks {
		if vs.Fallbacks[i].Dest == rule.Dest {
			found = true
			if vs.Fallbacks[i].Xver == 0 && rule.Xver > 0 {
				vs.Fallbacks[i].Xver = rule.Xver
				changed = true
			}
			break
		}
	}
	if !found {
		vs.Fallbacks = append(vs.Fallbacks, rule)
		changed = true
	}
	if !changed {
		return nil
	}
	b, err := json.Marshal(vs)
	if err != nil {
		return fmt.Errorf("store: marshal download inbound %d settings: %w", downloadInboundID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inbounds SET settings_json = ?, updated_at = ? WHERE id = ?`, string(b), now, downloadInboundID); err != nil {
		return fmt.Errorf("store: update download inbound %d fallbacks: %w", downloadInboundID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, dl.NodeID); err != nil {
		return fmt.Errorf("store: bump node %d revision for fallback bind: %w", dl.NodeID, err)
	}
	return nil
}

// removeFallbackRuleTx 从下行 REALITY 入站的 fallbacks 中移除自动补上的回落规则，并在同一事务里递增节点 revision。
func removeFallbackRuleTx(ctx context.Context, tx *sql.Tx, downloadInboundID int64, rule wire.FallbackRule, now int64) error {
	dl, err := getInboundTx(ctx, tx, downloadInboundID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var vs wire.VLESSSettings
	if err := json.Unmarshal([]byte(dl.SettingsJSON), &vs); err != nil {
		return fmt.Errorf("store: parse download inbound %d settings_json for fallback removal: %w", downloadInboundID, err)
	}
	filtered := make([]wire.FallbackRule, 0, len(vs.Fallbacks))
	removed := false
	for _, fb := range vs.Fallbacks {
		if fb.Name == "" && fb.ALPN == rule.ALPN && fb.Path == rule.Path && fb.Dest == rule.Dest {
			removed = true
			continue
		}
		filtered = append(filtered, fb)
	}
	if !removed {
		return nil
	}
	vs.Fallbacks = filtered
	b, err := json.Marshal(vs)
	if err != nil {
		return fmt.Errorf("store: marshal download inbound %d settings: %w", downloadInboundID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inbounds SET settings_json = ?, updated_at = ? WHERE id = ?`, string(b), now, downloadInboundID); err != nil {
		return fmt.Errorf("store: remove download inbound %d fallback: %w", downloadInboundID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, dl.NodeID); err != nil {
		return fmt.Errorf("store: bump node %d revision for fallback unbind: %w", dl.NodeID, err)
	}
	return nil
}
