package server

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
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
