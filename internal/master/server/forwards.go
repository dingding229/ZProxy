package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type forwardDTO struct {
	ID             int64                   `json:"id"`
	NodeID         int64                   `json:"node_id"`
	NodeName       string                  `json:"node_name"`
	Tag            string                  `json:"tag"`
	Kind           string                  `json:"kind"`
	RelayInbound   *relayInboundSummaryDTO `json:"relay_inbound,omitempty"`
	RelayForwardID *int64                  `json:"relay_forward_id,omitempty"`
	Chain          *forwardChainDTO        `json:"chain,omitempty"`
	Name           string                  `json:"name"`
	Listen         string                  `json:"listen"`
	Port           int                     `json:"port"`
	PortEnd        int                     `json:"port_end"`
	Network        string                  `json:"network"`
	Targets        []wire.ForwardTarget    `json:"targets"`
	Balance        string                  `json:"balance"`
	HealthCheck    bool                    `json:"health_check"`
	ConnLog        bool                    `json:"conn_log"`
	UDPIdleSec     int                     `json:"udp_idle_sec"`
	Enabled        bool                    `json:"enabled"`
	Remark         string                  `json:"remark"`
	Status         string                  `json:"status"`
	Error          string                  `json:"error,omitempty"`
	Health         []wire.TargetHealth     `json:"health,omitempty"`
	TodayUp        int64                   `json:"today_up"`
	TodayDown      int64                   `json:"today_down"`
	MonthUp        int64                   `json:"month_up"`
	MonthDown      int64                   `json:"month_down"`
	CreatedAt      int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
}

func (s *Server) toForwardDTO(f store.Forward, today, month store.TrafficPair) forwardDTO {
	return s.toForwardDTOWithChain(f, today, month, nil)
}

func (s *Server) toForwardDTOWithChain(f store.Forward, today, month store.TrafficPair, ch *store.ForwardChain) forwardDTO {
	status, errMsg, health := s.hub.ForwardRuntime(f.NodeID, f.ID)
	kind := f.Kind
	if kind == "" {
		kind = store.ForwardKindGeneric
	}
	var relayInb *relayInboundSummaryDTO
	var chainDTO *forwardChainDTO
	if kind == store.ForwardKindRelay {
		if ch != nil {
			chainDTO = toForwardChainDTO(*ch)
			relayInb = toRelayInboundSummaryFromChain(*ch)
			if ch.UpstreamDisabled {
				status = "landing_disabled"
				errMsg = ""
				health = nil
			}
		} else if f.RelayInboundID != nil {
			inbName := f.RelayInboundName
			if inbName == "" {
				inbName = f.RelayInboundTag
			}
			relayInb = &relayInboundSummaryDTO{
				ID:       *f.RelayInboundID,
				NodeID:   f.RelayLandingNodeID,
				NodeName: f.RelayLandingNodeName,
				Protocol: f.RelayInboundProto,
				Port:     f.RelayInboundPort,
				Name:     inbName,
				Tag:      f.RelayInboundTag,
			}
			if !f.RelayInboundEnabled || !f.RelayLandingEnabled {
				status = "landing_disabled"
				errMsg = ""
				health = nil
			}
		}
	}
	targets := f.Targets
	if targets == nil {
		targets = []wire.ForwardTarget{}
	}
	return forwardDTO{
		ID:             f.ID,
		NodeID:         f.NodeID,
		NodeName:       f.NodeName,
		Tag:            fmt.Sprintf("fwd-%d", f.ID),
		Kind:           kind,
		RelayInbound:   relayInb,
		RelayForwardID: f.RelayForwardID,
		Chain:          chainDTO,
		Name:           f.Name,
		Listen:         f.Listen,
		Port:           f.Port,
		PortEnd:        f.PortEnd(),
		Network:        f.Network,
		Targets:        targets,
		Balance:        f.Balance,
		HealthCheck:    f.HealthCheck,
		ConnLog:        f.ConnLog,
		UDPIdleSec:     f.UDPIdleSec,
		Enabled:        f.Enabled,
		Remark:         f.Remark,
		Status:         status,
		Error:          errMsg,
		Health:         health,
		TodayUp:        today.Up,
		TodayDown:      today.Down,
		MonthUp:        month.Up,
		MonthDown:      month.Down,
		CreatedAt:      f.CreatedAt,
		UpdatedAt:      f.UpdatedAt,
	}
}

func (s *Server) toForwardDTOsWithChains(ctx context.Context, list []store.Forward, todayMap, monthMap map[int64]store.TrafficPair) []forwardDTO {
	var chains map[int64]store.ForwardChain
	for _, f := range list {
		if f.Kind == store.ForwardKindRelay {
			chains, _ = s.store.ResolveForwardChainsBatch(ctx)
			break
		}
	}
	out := make([]forwardDTO, 0, len(list))
	for _, f := range list {
		var chPtr *store.ForwardChain
		if chains != nil {
			if ch, ok := chains[f.ID]; ok {
				chCopy := ch
				chPtr = &chCopy
			}
		}
		var td, mo store.TrafficPair
		if todayMap != nil {
			td = todayMap[f.ID]
		}
		if monthMap != nil {
			mo = monthMap[f.ID]
		}
		out = append(out, s.toForwardDTOWithChain(f, td, mo, chPtr))
	}
	return out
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

	out := s.toForwardDTOsWithChains(ctx, list, todayMap, monthMap)
	writeJSON(w, http.StatusOK, map[string]any{"forwards": out})
}

func (s *Server) handleCreateForward(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)

	var req struct {
		NodeID         int64                `json:"node_id"`
		Kind           string               `json:"kind"`
		RelayInboundID *int64               `json:"relay_inbound_id"`
		RelayForwardID *int64               `json:"relay_forward_id"`
		Name           string               `json:"name"`
		Listen         string               `json:"listen"`
		Port           int                  `json:"port"`
		Network        string               `json:"network"`
		Targets        []wire.ForwardTarget `json:"targets"`
		Balance        string               `json:"balance"`
		HealthCheck    bool                 `json:"health_check"`
		ConnLog        bool                 `json:"conn_log"`
		UDPIdleSec     int                  `json:"udp_idle_sec"`
		Enabled        *bool                `json:"enabled"`
		Remark         string               `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	// NF2：若传入 relay_inbound_id 或 relay_forward_id，走中转/多层转发创建流程。
	if req.RelayInboundID != nil || req.RelayForwardID != nil {
		if req.RelayInboundID != nil && req.RelayForwardID != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "relay_inbound_id and relay_forward_id are mutually exclusive")
			return
		}
		if req.NodeID <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "node_id is required")
			return
		}
		if req.Port < 0 || req.Port > 65535 {
			writeError(w, http.StatusBadRequest, "bad_request", "port must be 0 or between 1 and 65535")
			return
		}
		listen := strings.TrimSpace(req.Listen)
		if listen != "" {
			if _, perr := netip.ParseAddr(listen); perr != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "listen must be a valid IP address")
				return
			}
		}
		item := store.RelayCreateItem{
			NodeID:  req.NodeID,
			Port:    req.Port,
			Listen:  listen,
			Name:    strings.TrimSpace(req.Name),
			Network: strings.TrimSpace(req.Network),
		}
		var (
			created       []store.Forward
			affectedNodes []int64
			err           error
			refID         int64
		)
		if req.RelayInboundID != nil {
			refID = *req.RelayInboundID
			created, affectedNodes, err = s.store.CreateRelayForwards(ctx, refID, []store.RelayCreateItem{item})
		} else {
			refID = *req.RelayForwardID
			created, affectedNodes, err = s.store.CreateChainedRelayForwards(ctx, refID, []store.RelayCreateItem{item})
		}
		if err != nil {
			s.writeRelayError(w, err, "create relay forward failed", refID)
			return
		}
		for _, nid := range affectedNodes {
			s.hub.NotifyConfigChanged(nid)
		}
		dtos := s.toForwardDTOsWithChains(ctx, created, nil, nil)
		if len(dtos) == 0 {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to create relay forward")
			return
		}
		s.audit(ctx, admin.Username, "relay.create", dtos[0].Name, map[string]any{
			"node_id":          dtos[0].NodeID,
			"forward_id":       dtos[0].ID,
			"relay_inbound_id": req.RelayInboundID,
			"relay_forward_id": req.RelayForwardID,
		}, clientIPString(r))
		writeJSON(w, http.StatusCreated, dtos[0])
		return
	}
	if req.Kind != "" && req.Kind != store.ForwardKindGeneric {
		writeError(w, http.StatusBadRequest, "bad_request", "POST /api/forwards requires relay_inbound_id or relay_forward_id for relay entries")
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
	dtos := s.toForwardDTOsWithChains(ctx, []store.Forward{fwd}, todayMap, monthMap)
	writeJSON(w, http.StatusOK, dtos[0])
}
