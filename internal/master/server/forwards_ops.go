package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) handleUpdateForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
		return
	}
	existing, err := s.store.GetForward(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("get forward for update failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	node, err := s.store.GetNode(ctx, existing.NodeID)
	if err != nil {
		s.log.Error("get node for update forward failed", "node_id", existing.NodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name           *string               `json:"name"`
		Listen         *string               `json:"listen"`
		Port           *int                  `json:"port"`
		PortSpan       *int                  `json:"port_span"`
		Network        *string               `json:"network"`
		RelayInboundID *int64                `json:"relay_inbound_id"`
		RelayForwardID *int64                `json:"relay_forward_id"`
		Targets        *[]wire.ForwardTarget `json:"targets"`
		Balance        *string               `json:"balance"`
		HealthCheck    *bool                 `json:"health_check"`
		ConnLog        *bool                 `json:"conn_log"`
		UDPIdleSec     *int                  `json:"udp_idle_sec"`
		Enabled        *bool                 `json:"enabled"`
		Remark         *string               `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	var targetOpt *store.ForwardTargetUpdate
	if existing.Kind == store.ForwardKindRelay {
		if req.Targets != nil || req.Balance != nil || (req.PortSpan != nil && *req.PortSpan != existing.PortSpan) {
			writeError(w, http.StatusBadRequest, "relay_locked", "targets, balance, and port_span are locked for relay entries")
			return
		}
		if req.RelayInboundID != nil || req.RelayForwardID != nil {
			if req.RelayInboundID != nil && req.RelayForwardID != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "relay_inbound_id and relay_forward_id are mutually exclusive")
				return
			}
			targetOpt = &store.ForwardTargetUpdate{
				RelayInboundID: req.RelayInboundID,
				RelayForwardID: req.RelayForwardID,
			}
			if req.Network != nil && strings.EqualFold(strings.TrimSpace(*req.Network), "tcp_udp") {
				n := wire.ForwardNetTCPUDP
				req.Network = &n
			}
		} else if req.Network != nil {
			if existing.RelayForwardID != nil {
				upFwd, err := s.store.GetForward(ctx, *existing.RelayForwardID)
				if err != nil {
					if errors.Is(err, store.ErrNotFound) {
						writeError(w, http.StatusNotFound, "not_found", "upstream forward not found")
						return
					}
					s.log.Error("get upstream forward for update relay failed", "forward_id", *existing.RelayForwardID, "err", err)
					writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				normNet, err := store.ValidateNetworkSubset(upFwd.Network, *req.Network)
				if err != nil {
					writeError(w, http.StatusBadRequest, "bad_request", err.Error())
					return
				}
				*req.Network = normNet
			} else if existing.RelayInboundID != nil {
				inb, err := s.store.GetInbound(ctx, *existing.RelayInboundID)
				if err != nil {
					if errors.Is(err, store.ErrNotFound) {
						writeError(w, http.StatusNotFound, "not_found", "landing inbound not found")
						return
					}
					s.log.Error("get landing inbound for update relay failed", "inbound_id", *existing.RelayInboundID, "err", err)
					writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				normNet, err := store.NormalizeRelayNetwork(inb, *req.Network)
				if err != nil {
					writeError(w, http.StatusBadRequest, "bad_request", err.Error())
					return
				}
				*req.Network = normNet
			} else {
				writeError(w, http.StatusBadRequest, "bad_request", "relay target is missing")
				return
			}
		}
	}

	in := forwardInput{
		Name:        existing.Name,
		Listen:      existing.Listen,
		Port:        existing.Port,
		Network:     existing.Network,
		Targets:     existing.Targets,
		Balance:     existing.Balance,
		HealthCheck: existing.HealthCheck,
		ConnLog:     existing.ConnLog,
		UDPIdleSec:  existing.UDPIdleSec,
		Remark:      existing.Remark,
	}
	if req.Name != nil {
		in.Name = *req.Name
	}
	if req.Listen != nil {
		in.Listen = *req.Listen
	}
	if req.Port != nil {
		in.Port = *req.Port
	}
	if req.Network != nil {
		in.Network = *req.Network
	}
	if req.Targets != nil {
		in.Targets = *req.Targets
	}
	if req.Balance != nil {
		in.Balance = *req.Balance
	}
	if req.HealthCheck != nil {
		in.HealthCheck = *req.HealthCheck
	}
	if req.ConnLog != nil {
		in.ConnLog = *req.ConnLog
	}
	if req.UDPIdleSec != nil {
		in.UDPIdleSec = *req.UDPIdleSec
	}
	if req.Remark != nil {
		in.Remark = *req.Remark
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	v, errCode, errMsg := validateForward(in, node.Address)
	if errCode != "" {
		writeError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}

	updated, affectedDownstream, err := s.store.UpdateForwardWithCascade(ctx, store.Forward{
		ID:          existing.ID,
		NodeID:      existing.NodeID,
		Name:        v.Name,
		Listen:      v.Listen,
		Port:        v.Port,
		Network:     v.Network,
		Targets:     v.Targets,
		Balance:     v.Balance,
		HealthCheck: v.HealthCheck,
		ConnLog:     v.ConnLog,
		UDPIdleSec:  v.UDPIdleSec,
		Enabled:     enabled,
		Remark:      v.Remark,
	}, targetOpt)
	if err != nil {
		if errors.Is(err, store.ErrForwardChainTooLong) {
			writeError(w, http.StatusBadRequest, "forward_chain_too_long", err.Error())
			return
		}
		if errors.Is(err, store.ErrForwardChainCycle) || errors.Is(err, store.ErrRelayInvalidNetwork) || errors.Is(err, store.ErrRelaySameNode) || errors.Is(err, store.ErrRelayUnsupported) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if errors.Is(err, store.ErrRelayPortConflict) {
			writeError(w, http.StatusConflict, "relay_port_conflict", err.Error())
			return
		}
		var pce *store.PortConflictError
		if errors.As(err, &pce) {
			writeError(w, http.StatusConflict, "port_conflict", pce.Error())
			return
		}
		if errors.Is(err, store.ErrPortConflict) {
			writeError(w, http.StatusConflict, "port_conflict", err.Error())
			return
		}
		if errors.Is(err, store.ErrNoFreePort) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("update forward failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(ctx, updated.NodeID)
	for _, dn := range affectedDownstream {
		s.hub.NotifyConfigChanged(dn)
	}
	s.audit(ctx, admin.Username, "forward.update", fmt.Sprintf("%s/%s", node.Name, updated.Name), map[string]any{
		"node_id":    updated.NodeID,
		"forward_id": updated.ID,
		"port":       updated.Port,
		"network":    updated.Network,
		"enabled":    updated.Enabled,
	}, clientIPString(r))

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, _ := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	dtos := s.toForwardDTOsWithChains(ctx, []store.Forward{updated}, todayMap, monthMap)
	writeJSON(w, http.StatusOK, dtos[0])
}

func (s *Server) handleDeleteForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
		return
	}
	existing, err := s.store.GetForward(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("get forward for delete failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.DeleteForward(ctx, id); err != nil {
		var inUseErr *store.ForwardInUseError
		if errors.As(err, &inUseErr) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":    "forward_in_use",
					"message": inUseErr.Error(),
					"details": map[string]any{
						"downstreams": inUseErr.Downstreams,
					},
				},
			})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("delete forward failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(ctx, existing.NodeID)
	s.audit(ctx, admin.Username, "forward.delete", fmt.Sprintf("%s/%s", existing.NodeName, existing.Name), map[string]any{
		"node_id":    existing.NodeID,
		"forward_id": id,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetForwardEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		admin, _, _ := auth.SessionFromContext(ctx)
		id, err := parseIDParam(r, "id")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
			return
		}
		updated, downNodes, err := s.store.SetForwardEnabledWithCascade(ctx, id, enabled)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "forward not found")
				return
			}
			s.log.Error("set forward enabled failed", "forward_id", id, "enabled", enabled, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		s.applyChange(ctx, updated.NodeID)
		for _, dn := range downNodes {
			s.hub.NotifyConfigChanged(dn)
		}
		action := "forward.disable"
		if enabled {
			action = "forward.enable"
		}
		s.audit(ctx, admin.Username, action, fmt.Sprintf("%s/%s", updated.NodeName, updated.Name), map[string]any{
			"node_id":    updated.NodeID,
			"forward_id": updated.ID,
			"enabled":    enabled,
		}, clientIPString(r))

		loc := s.store.LoadTimezone(ctx)
		now := store.Now()
		todayMap, monthMap, _ := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
		writeJSON(w, http.StatusOK, s.toForwardDTO(updated, todayMap[updated.ID], monthMap[updated.ID]))
	}
}

func (s *Server) handleForwardTraffic(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
		return
	}
	if _, err := s.store.GetForward(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("get forward for traffic failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	q := r.URL.Query()
	granularity := q.Get("granularity")
	if granularity == "" {
		granularity = "hour"
	}
	if granularity != "hour" && granularity != "day" {
		writeError(w, http.StatusBadRequest, "bad_request", "granularity must be hour or day")
		return
	}

	now := store.Now()
	var from, to int64
	if raw := q.Get("to"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid to")
			return
		}
		to = v
	} else {
		to = now
	}
	if raw := q.Get("from"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid from")
			return
		}
		from = v
	} else if granularity == "hour" {
		from = to - 24*3600
	} else {
		from = to - 30*86400
	}
	if from > to {
		writeError(w, http.StatusBadRequest, "bad_request", "from must be <= to")
		return
	}
	maxSpan := int64(90 * 86400)
	if granularity == "day" {
		maxSpan = maxDailySpanSec
	}
	if to-from > maxSpan {
		writeError(w, http.StatusBadRequest, "bad_request", "time range exceeds maximum allowed span")
		return
	}

	loc := s.store.LoadTimezone(ctx)
	points, err := s.store.QueryForwardTrafficSeries(ctx, id, from, to, granularity, loc)
	if err != nil {
		s.log.Error("query forward traffic series failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"granularity": granularity,
		"from":        from,
		"to":          to,
		"points":      points,
	})
}

func (s *Server) handleForwardConnLogs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
		return
	}
	if _, err := s.store.GetForward(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("get forward for conn logs failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	filter := store.ForwardConnLogFilter{ForwardID: id}
	limit, beforeID, errMsg := parseCursorPagination(r, 0)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}
	filter.Limit = limit
	filter.BeforeID = beforeID

	logs, err := s.store.ListForwardConnLogs(ctx, filter)
	if err != nil {
		s.log.Error("list forward conn logs failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleAllForwardConnLogs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	var filter store.ForwardConnLogFilter
	if raw := q.Get("node_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		filter.NodeID = v
	}
	if raw := q.Get("forward_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid forward_id")
			return
		}
		filter.ForwardID = v
	}
	filter.IP = q.Get("ip")
	limit, beforeID, errMsg := parseCursorPagination(r, 0)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}
	filter.Limit = limit
	filter.BeforeID = beforeID

	logs, err := s.store.ListForwardConnLogs(ctx, filter)
	if err != nil {
		s.log.Error("list all forward conn logs failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}
