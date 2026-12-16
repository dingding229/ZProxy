package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
	RelayInbound      *relayInboundSummaryDTO `json:"relay_inbound,omitempty"`
	RelayForwardID    *int64                  `json:"relay_forward_id,omitempty"`
	RelayTargetHost   string                  `json:"relay_target_host,omitempty"`
	Chain             *forwardChainDTO        `json:"chain,omitempty"`
	Name              string                  `json:"name"`
	Listen            string                  `json:"listen"`
	SendThrough       string                  `json:"send_through,omitempty"`
	SendThroughStatus string                  `json:"send_through_status,omitempty"`
	Port              int                     `json:"port"`
	PublicPort        int                     `json:"public_port"`
	PortEnd           int                     `json:"port_end"`
	Network           string                  `json:"network"`
	Targets           []wire.ForwardTarget    `json:"targets"`
	HealthCheck       bool                    `json:"health_check"`
	ConnLog           bool                    `json:"conn_log"`
	UDPIdleSec        int                     `json:"udp_idle_sec"`
	Enabled           bool                    `json:"enabled"`
	Remark            string                  `json:"remark"`
	Status            string                  `json:"status"`
	Error             string                  `json:"error,omitempty"`
	Warnings          []string                `json:"warnings,omitempty"`
	Health            []wire.TargetHealth     `json:"health,omitempty"`
	NoAssignedUsers   bool                    `json:"no_assigned_users,omitempty"`
	ExtEntryCount     int                     `json:"ext_entry_count"`
	TodayUp           int64                   `json:"today_up"`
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
	var relayInb *relayInboundSummaryDTO
	var chainDTO *forwardChainDTO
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
	targets := f.Targets
	if targets == nil {
		targets = []wire.ForwardTarget{}
	}
	return forwardDTO{
		ID:             f.ID,
		NodeID:         f.NodeID,
		NodeName:       f.NodeName,
		Tag:            fmt.Sprintf("fwd-%d", f.ID),
		RelayInbound:    relayInb,
		RelayForwardID:  f.RelayForwardID,
		RelayTargetHost: f.RelayTargetHost,
		Chain:           chainDTO,
		Name:           f.Name,
		Listen:         f.Listen,
		SendThrough:    f.SendThrough,
		Port:           f.Port,
		PublicPort:     f.PublicPort,
		PortEnd:        f.PortEnd(),
		Network:        f.Network,
		Targets:        targets,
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
	var nodeByID map[int64]store.Node
	var extEntryCounts map[int64]int
	if len(list) > 0 {
		chains, _ = s.store.ResolveForwardChainsBatch(ctx)
		extEntryCounts, _ = s.store.CountExtEntriesByForwardIDs(ctx)
		needNodes := false
		for _, f := range list {
			if strings.TrimSpace(f.SendThrough) != "" {
				needNodes = true
				break
			}
		}
		if needNodes {
			if nodes, err := s.store.ListNodes(ctx); err == nil {
				nodeByID = make(map[int64]store.Node, len(nodes))
				for _, n := range nodes {
					nodeByID[n.ID] = n
				}
			}
		}
	}
	out := make([]forwardDTO, 0, len(list))
	userPortsByNode := make(map[int64]map[int64]map[int64]int)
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
		dto := s.toForwardDTOWithChain(f, td, mo, chPtr)
		if extEntryCounts != nil {
			dto.ExtEntryCount = extEntryCounts[f.ID]
		}
		if strings.TrimSpace(f.SendThrough) != "" && nodeByID != nil {
			if n, ok := nodeByID[f.NodeID]; ok {
				if store.NodeHasCapability(n.CapabilitiesJSON, wire.CapForwardSendThrough) {
					dto.SendThroughStatus = "applied"
				} else {
					dto.SendThroughStatus = "stripped"
				}
			}
		}
		// 端口段转发未分配任何用户时，configbuild 不会下发具体监听/探测端口，标记供前端准确提示。
		if dto.PortEnd > dto.Port && dto.RelayInbound != nil && dto.RelayInbound.NodeID > 0 && dto.RelayInbound.ID > 0 {
			landingNID := dto.RelayInbound.NodeID
			nodePorts, loaded := userPortsByNode[landingNID]
			if !loaded {
				if m, perr := s.store.ListUserPortsByNode(ctx, landingNID); perr == nil {
					nodePorts = m
				} else {
					nodePorts = map[int64]map[int64]int{}
				}
				userPortsByNode[landingNID] = nodePorts
			}
			if len(nodePorts[dto.RelayInbound.ID]) == 0 {
				dto.NoAssignedUsers = true
			}
		}
		out = append(out, dto)
	}
	return out
}

func (s *Server) attachForwardDTOWarnings(ctx context.Context, dtos []forwardDTO) []string {
	if len(dtos) == 0 {
		return nil
	}
	nodeCache := make(map[int64]store.Node)
	var all []string
	for i := range dtos {
		n, ok := nodeCache[dtos[i].NodeID]
		if !ok {
			loaded, err := s.store.GetNode(ctx, dtos[i].NodeID)
			if err != nil {
				continue
			}
			n = loaded
			nodeCache[dtos[i].NodeID] = n
		}
		ws := checkForwardLocalAddrWarnings(n, dtos[i].Listen, dtos[i].SendThrough)
		if len(ws) > 0 {
			dtos[i].Warnings = ws
			all = append(all, ws...)
		}
	}
	return all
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

	list, err := s.store.ListForwardsByFilter(ctx, nodeID)
	if err != nil {
		s.serverError(w, r, "handleListForwards", err)
		return
	}

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.serverError(w, r, "handleListForwards", err)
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
		RelayInboundID  *int64               `json:"relay_inbound_id"`
		RelayForwardID  *int64               `json:"relay_forward_id"`
		RelayTargetHost string               `json:"relay_target_host"`
		Name            string               `json:"name"`
		Listen         string               `json:"listen"`
		SendThrough    string               `json:"send_through"`
		Port           int                  `json:"port"`
		PublicPort     int                  `json:"public_port"`
		Network        string               `json:"network"`
		Targets        []wire.ForwardTarget `json:"targets"`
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
		if ppCode, ppMsg := validatePublicPort(req.PublicPort, 1); ppCode != "" {
			writeError(w, http.StatusBadRequest, ppCode, ppMsg)
			return
		}
		listen, _, lerr := validateForwardListen(req.Listen)
		if lerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", lerr.Error())
			return
		}
		sendThrough, serr := validateForwardSendThrough(req.SendThrough)
		if serr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", serr.Error())
			return
		}
		var relayTargetHost string
		var relayHostWarnings []string
		if strings.TrimSpace(req.RelayTargetHost) != "" {
			if req.RelayForwardID == nil {
				writeError(w, http.StatusBadRequest, "bad_request", "relay_target_host is only supported when relay_forward_id is set")
				return
			}
			upFwd, uerr := s.store.GetForward(ctx, *req.RelayForwardID)
			if uerr != nil {
				if errors.Is(uerr, store.ErrNotFound) {
					writeError(w, http.StatusNotFound, "not_found", "upstream forward not found")
					return
				}
				s.serverError(w, r, "handleCreateForward", uerr)
				return
			}
			upNode, nerr := s.store.GetNode(ctx, upFwd.NodeID)
			if nerr != nil {
				s.serverError(w, r, "handleCreateForward", nerr)
				return
			}
			var rerr error
			relayTargetHost, relayHostWarnings, rerr = validateRelayTargetHost(req.RelayTargetHost, upNode, upFwd)
			if rerr != nil {
				writeError(w, http.StatusBadRequest, "bad_request", rerr.Error())
				return
			}
		}
		item := store.RelayCreateItem{
			NodeID:          req.NodeID,
			Port:            req.Port,
			PublicPort:      req.PublicPort,
			Listen:          listen,
			SendThrough:     sendThrough,
			RelayTargetHost: relayTargetHost,
			Name:            strings.TrimSpace(req.Name),
			Network:         strings.TrimSpace(req.Network),
			Enabled:         req.Enabled,
		}
		var (
			created           []store.Forward
			affectedNodes     []int64
			err               error
			refID             int64
			portCheckWarnings []string
		)
		if req.RelayInboundID != nil {
			refID = *req.RelayInboundID
			span, defNet := 1, wire.ForwardNetTCPUDP
			if refInb, ierr := s.store.GetInbound(ctx, refID); ierr == nil {
				spec := inboundLivePortSpec(refInb.Protocol, refInb.Listen, refInb.Port, refInb.SettingsJSON)
				defNet = spec.Network
				if len(spec.Ranges) > 0 {
					span = spec.Ranges[0].End - spec.Ranges[0].Start + 1
				}
			}
			if cMsg, warns := s.checkRelayItemsLiveBeforeCreate(ctx, []store.RelayCreateItem{item}, defNet, span); cMsg != "" {
				writeError(w, http.StatusConflict, "port_in_use", cMsg)
				return
			} else {
				portCheckWarnings = warns
			}
			created, affectedNodes, err = s.store.CreateRelayForwards(ctx, refID, []store.RelayCreateItem{item})
		} else {
			refID = *req.RelayForwardID
			span, defNet := 1, wire.ForwardNetTCPUDP
			if upFwd, ferr := s.store.GetForward(ctx, refID); ferr == nil {
				defNet = upFwd.Network
				if upFwd.PortEnd() > upFwd.Port {
					span = upFwd.PortEnd() - upFwd.Port + 1
				}
			}
			if cMsg, warns := s.checkRelayItemsLiveBeforeCreate(ctx, []store.RelayCreateItem{item}, defNet, span); cMsg != "" {
				writeError(w, http.StatusConflict, "port_in_use", cMsg)
				return
			} else {
				portCheckWarnings = warns
			}
			created, affectedNodes, err = s.store.CreateChainedRelayForwards(ctx, refID, []store.RelayCreateItem{item})
		}
		if err != nil {
			s.writeRelayError(w, r, err, "create relay forward failed", refID)
			return
		}
		for _, nid := range affectedNodes {
			s.hub.NotifyConfigChanged(nid)
		}
		dtos := s.toForwardDTOsWithChains(ctx, created, nil, nil)
		if len(dtos) == 0 {
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to create relay forward", "handleCreateForward", errors.New("create relay forward returned empty result"), "node_id", req.NodeID)
			return
		}
		if relayNode, nerr := s.store.GetNode(ctx, dtos[0].NodeID); nerr == nil {
			dtos[0].Warnings = append(checkForwardLocalAddrWarnings(relayNode, dtos[0].Listen, dtos[0].SendThrough), relayHostWarnings...)
		} else if len(relayHostWarnings) > 0 {
			dtos[0].Warnings = relayHostWarnings
		}
		if len(portCheckWarnings) > 0 {
			dtos[0].Warnings = append(dtos[0].Warnings, portCheckWarnings...)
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
	writeError(w, http.StatusBadRequest, "bad_request", "POST /api/forwards requires relay_inbound_id or relay_forward_id")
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
		s.serverError(w, r, "handleGetForward", err)
		return
	}

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.serverError(w, r, "handleGetForward", err)
		return
	}
	dtos := s.toForwardDTOsWithChains(ctx, []store.Forward{fwd}, todayMap, monthMap)
	writeJSON(w, http.StatusOK, dtos[0])
}
