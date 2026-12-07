package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type forwardDTO struct {
	ID           int64                   `json:"id"`
	NodeID       int64                   `json:"node_id"`
	NodeName     string                  `json:"node_name"`
	Tag          string                  `json:"tag"`
	Kind         string                  `json:"kind"`
	RelayInbound *relayInboundSummaryDTO `json:"relay_inbound,omitempty"`
	Name         string                  `json:"name"`
	Listen       string                  `json:"listen"`
	Port         int                     `json:"port"`
	Network      string                  `json:"network"`
	Targets      []wire.ForwardTarget    `json:"targets"`
	Balance      string                  `json:"balance"`
	HealthCheck  bool                    `json:"health_check"`
	ConnLog      bool                    `json:"conn_log"`
	UDPIdleSec   int                     `json:"udp_idle_sec"`
	Enabled      bool                    `json:"enabled"`
	Remark       string                  `json:"remark"`
	Status       string                  `json:"status"`
	Error        string                  `json:"error,omitempty"`
	Health       []wire.TargetHealth     `json:"health,omitempty"`
	TodayUp      int64                   `json:"today_up"`
	TodayDown    int64                   `json:"today_down"`
	MonthUp      int64                   `json:"month_up"`
	MonthDown    int64                   `json:"month_down"`
	CreatedAt    int64                   `json:"created_at"`
	UpdatedAt    int64                   `json:"updated_at"`
}

func (s *Server) toForwardDTO(f store.Forward, today, month store.TrafficPair) forwardDTO {
	status, errMsg, health := s.hub.ForwardRuntime(f.NodeID, f.ID)
	kind := f.Kind
	if kind == "" {
		kind = store.ForwardKindGeneric
	}
	var relayInb *relayInboundSummaryDTO
	if kind == store.ForwardKindRelay && f.RelayInboundID != nil {
		relayInb = &relayInboundSummaryDTO{
			ID:       *f.RelayInboundID,
			NodeID:   f.RelayLandingNodeID,
			NodeName: f.RelayLandingNodeName,
			Protocol: f.RelayInboundProto,
			Port:     f.RelayInboundPort,
			Name:     f.RelayInboundTag,
		}
		if !f.RelayInboundEnabled || !f.RelayLandingEnabled {
			status = "landing_disabled"
			errMsg = ""
			health = nil
		}
	}
	targets := f.Targets
	if targets == nil {
		targets = []wire.ForwardTarget{}
	}
	return forwardDTO{
		ID:           f.ID,
		NodeID:       f.NodeID,
		NodeName:     f.NodeName,
		Tag:          fmt.Sprintf("fwd-%d", f.ID),
		Kind:         kind,
		RelayInbound: relayInb,
		Name:         f.Name,
		Listen:       f.Listen,
		Port:         f.Port,
		Network:      f.Network,
		Targets:      targets,
		Balance:      f.Balance,
		HealthCheck:  f.HealthCheck,
		ConnLog:      f.ConnLog,
		UDPIdleSec:   f.UDPIdleSec,
		Enabled:      f.Enabled,
		Remark:       f.Remark,
		Status:       status,
		Error:        errMsg,
		Health:       health,
		TodayUp:      today.Up,
		TodayDown:    today.Down,
		MonthUp:      month.Up,
		MonthDown:    month.Down,
		CreatedAt:    f.CreatedAt,
		UpdatedAt:    f.UpdatedAt,
	}
}

func (s *Server) handleListForwards(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var nodeID int64
	if raw := r.URL.Query().Get("node_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		nodeID = v
	}

	kind := r.URL.Query().Get("kind")
	if kind != "" && kind != store.ForwardKindGeneric && kind != store.ForwardKindRelay {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be generic or relay")
		return
	}

	list, err := s.store.ListForwardsByFilter(ctx, nodeID, kind)
	if err != nil {
		s.log.Error("list forwards failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.log.Error("load forward traffic totals failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	out := make([]forwardDTO, 0, len(list))
	for _, f := range list {
		out = append(out, s.toForwardDTO(f, todayMap[f.ID], monthMap[f.ID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"forwards": out})
}

func (s *Server) handleCreateForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)

	var req struct {
		NodeID      int64                `json:"node_id"`
		Kind        string               `json:"kind"`
		Name        string               `json:"name"`
		Listen      string               `json:"listen"`
		Port        int                  `json:"port"`
		Network     string               `json:"network"`
		Targets     []wire.ForwardTarget `json:"targets"`
		Balance     string               `json:"balance"`
		HealthCheck bool                 `json:"health_check"`
		ConnLog     bool                 `json:"conn_log"`
		UDPIdleSec  int                  `json:"udp_idle_sec"`
		Enabled     *bool                `json:"enabled"`
		Remark      string               `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Kind != "" && req.Kind != store.ForwardKindGeneric {
		writeError(w, http.StatusBadRequest, "bad_request", "POST /api/forwards only creates generic forwards; use POST /api/inbounds/{id}/relays for relay entries")
		return
	}
	if req.NodeID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "node_id is required")
		return
	}
	node, err := s.store.GetNode(ctx, req.NodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for create forward failed", "node_id", req.NodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	v, errCode, errMsg := validateForward(forwardInput{
		Name:        req.Name,
		Listen:      req.Listen,
		Port:        req.Port,
		Network:     req.Network,
		Targets:     req.Targets,
		Balance:     req.Balance,
		HealthCheck: req.HealthCheck,
		ConnLog:     req.ConnLog,
		UDPIdleSec:  req.UDPIdleSec,
		Remark:      req.Remark,
	}, node.Address)
	if errCode != "" {
		writeError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	created, err := s.store.CreateForward(ctx, store.Forward{
		NodeID:      req.NodeID,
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
	})
	if err != nil {
		var pce *store.PortConflictError
		if errors.As(err, &pce) {
			writeError(w, http.StatusConflict, "port_conflict", pce.Error())
			return
		}
		if errors.Is(err, store.ErrPortConflict) {
			writeError(w, http.StatusConflict, "port_conflict", err.Error())
			return
		}
		s.log.Error("create forward failed", "node_id", req.NodeID, "name", v.Name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(ctx, created.NodeID)
	s.audit(ctx, admin.Username, "forward.create", fmt.Sprintf("%s/%s", node.Name, created.Name), map[string]any{
		"node_id":    created.NodeID,
		"forward_id": created.ID,
		"port":       created.Port,
		"network":    created.Network,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, s.toForwardDTO(created, store.TrafficPair{}, store.TrafficPair{}))
}

func (s *Server) handleGetForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
		return
	}
	fwd, err := s.store.GetForward(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "forward not found")
			return
		}
		s.log.Error("get forward failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.log.Error("load forward traffic totals failed", "forward_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, s.toForwardDTO(fwd, todayMap[fwd.ID], monthMap[fwd.ID]))
}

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
		Name        *string               `json:"name"`
		Listen      *string               `json:"listen"`
		Port        *int                  `json:"port"`
		Network     *string               `json:"network"`
		Targets     *[]wire.ForwardTarget `json:"targets"`
		Balance     *string               `json:"balance"`
		HealthCheck *bool                 `json:"health_check"`
		ConnLog     *bool                 `json:"conn_log"`
		UDPIdleSec  *int                  `json:"udp_idle_sec"`
		Enabled     *bool                 `json:"enabled"`
		Remark      *string               `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	if existing.Kind == store.ForwardKindRelay {
		if req.Targets != nil || req.Balance != nil || req.Network != nil {
			writeError(w, http.StatusBadRequest, "relay_locked", "targets, balance, and network are locked for relay entries")
			return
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

	updated, err := s.store.UpdateForward(ctx, store.Forward{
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
	})
	if err != nil {
		var pce *store.PortConflictError
		if errors.As(err, &pce) {
			writeError(w, http.StatusConflict, "port_conflict", pce.Error())
			return
		}
		if errors.Is(err, store.ErrPortConflict) {
			writeError(w, http.StatusConflict, "port_conflict", err.Error())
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
	writeJSON(w, http.StatusOK, s.toForwardDTO(updated, todayMap[updated.ID], monthMap[updated.ID]))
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
		updated, err := s.store.SetForwardEnabled(ctx, id, enabled)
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

	q := r.URL.Query()
	filter := store.ForwardConnLogFilter{ForwardID: id}
	if raw := q.Get("before_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid before_id")
			return
		}
		filter.BeforeID = v
	}
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		filter.Limit = v
	}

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
	if raw := q.Get("before_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid before_id")
			return
		}
		filter.BeforeID = v
	}
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		filter.Limit = v
	}

	logs, err := s.store.ListForwardConnLogs(ctx, filter)
	if err != nil {
		s.log.Error("list all forward conn logs failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}
