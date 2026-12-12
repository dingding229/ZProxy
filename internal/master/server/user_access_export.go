package server

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) handleUserAccessExportCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	userID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleUserAccessExportCSV", err)
		return
	}

	params, msg := parseUserAccessParams(r, "none")
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	params.GroupBy = "none"
	params.Limit = maxAccessQueryLimit
	params.Cursor = ""

	release, ok := acquireSem(s.exportSem)
	if !ok {
		writeError(w, http.StatusTooManyRequests, "export_busy", "too many concurrent exports or downloads, please try again later")
		return
	}
	defer release()

	res, err := s.queryUserAccess(ctx, userID, params)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleUserAccessExportCSV", err)
		return
	}

	s.audit(ctx, admin.Username, "user.access_export", user.Name, map[string]any{
		"user_id":       user.ID,
		"from":          params.From,
		"to":            params.To,
		"node_id":       params.NodeID,
		"keyword":       params.Keyword,
		"row_count":     len(res.Entries),
		"partial_nodes": res.PartialNodes,
	}, clientIPString(r))

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="user-%d-access.csv"`, user.ID))
	w.WriteHeader(http.StatusOK)

	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"time", "node_id", "node_name", "inbound", "inbound_name",
		"user_id", "source", "destination", "dest_ip", "network",
		"up", "down", "duration_ms",
	})
	for _, e := range res.Entries {
		_ = cw.Write([]string{
			time.Unix(e.Time, 0).UTC().Format(time.RFC3339),
			strconv.FormatInt(e.NodeID, 10),
			sanitizeCSVCell(e.NodeName),
			sanitizeCSVCell(e.Inbound),
			sanitizeCSVCell(e.InboundName),
			strconv.FormatInt(e.UserID, 10),
			sanitizeCSVCell(e.Source),
			sanitizeCSVCell(e.Destination),
			sanitizeCSVCell(e.DestIP),
			sanitizeCSVCell(e.Network),
			strconv.FormatUint(e.Up, 10),
			strconv.FormatUint(e.Down, 10),
			strconv.FormatInt(e.DurationMs, 10),
		})
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		s.log.Warn("flush user access csv failed", "user_id", userID, "request_id", RequestID(r), "err", err)
	}
}

// sanitizeCSVCell 防止 CSV 公式注入（Excel/LibreOffice 将 =/+/-/@/\t/\r/\n 开头单元格当作公式执行）。
func sanitizeCSVCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + v
	}
	return v
}

// extractSourceIP 从 "ip:port"、"[ipv6]:port" 或裸 IP 字符串中提取规范化的 netip.Addr。
func extractSourceIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else {
		s = strings.TrimPrefix(s, "[")
		s = strings.TrimSuffix(s, "]")
	}
	// 去除可能的 IPv6 zone（如 fe80::1%eth0）
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// sanitizeAccessSource 主控兜底（ALV1）：旧版 Agent 的 Snell 审计把出站连接本地地址记入 Source，
// 若入站为 snell 且 Source 的 IP 等于节点自身地址（address / reported_ipv4 / reported_ipv6）或环回/私网地址，则置空。
func sanitizeAccessSource(source, inboundProto string, node store.Node) string {
	source = strings.TrimSpace(source)
	if source == "" || inboundProto != wire.ProtoSnell {
		return source
	}
	ip, ok := extractSourceIP(source)
	if !ok {
		return source
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return ""
	}
	for _, cand := range []string{node.Address, node.ReportedIPv4, node.ReportedIPv6} {
		if nodeIP, ok := extractSourceIP(cand); ok && nodeIP == ip {
			return ""
		}
	}
	return source
}
