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
)

// relaySummaryDTO 是附着在入站列表/详情和删除响应上的中转入口简要信息。
type relaySummaryDTO struct {
	ForwardID int64  `json:"forward_id"`
	NodeID    int64  `json:"node_id"`
	NodeName  string `json:"node_name"`
	Port      int    `json:"port"`
	PortEnd   int    `json:"port_end"`
	Status    string `json:"status"`
}

// relayInboundSummaryDTO 是附着在转发列表/详情上的落地入站简要信息。
type relayInboundSummaryDTO struct {
	ID       int64  `json:"id"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Name     string `json:"name"`
}

func (s *Server) relayStatus(f store.Forward) string {
	if f.Kind == store.ForwardKindRelay && (!f.RelayInboundEnabled || !f.RelayLandingEnabled) {
		return "landing_disabled"
	}
	status, _, _ := s.hub.ForwardRuntime(f.NodeID, f.ID)
	return status
}

func (s *Server) toRelaySummary(f store.Forward) relaySummaryDTO {
	return relaySummaryDTO{
		ForwardID: f.ID,
		NodeID:    f.NodeID,
		NodeName:  f.NodeName,
		Port:      f.Port,
		PortEnd:   f.PortEnd(),
		Status:    s.relayStatus(f),
	}
}

func (s *Server) attachInboundRelays(ctx context.Context, dtos []inboundDTO) {
	if len(dtos) == 0 {
		return
	}
	ids := make([]int64, len(dtos))
	for i := range dtos {
		ids[i] = dtos[i].ID
	}
	byInb, err := s.store.ListRelaysByInboundIDs(ctx, ids)
	if err != nil {
		s.log.Warn("load relays for inbounds failed", "err", err)
		return
	}
	for i := range dtos {
		relays := byInb[dtos[i].ID]
		dtos[i].RelayCount = len(relays)
		if len(relays) > 0 {
			sums := make([]relaySummaryDTO, 0, len(relays))
			for _, f := range relays {
				sums = append(sums, s.toRelaySummary(f))
			}
			dtos[i].Relays = sums
		} else {
			dtos[i].Relays = []relaySummaryDTO{}
		}
	}
}

func (s *Server) handleListInboundRelays(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	inbID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	if _, err := s.store.GetInbound(ctx, inbID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("get inbound for list relays failed", "inbound_id", inbID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	relays, err := s.store.ListRelaysByInbound(ctx, inbID)
	if err != nil {
		s.log.Error("list inbound relays failed", "inbound_id", inbID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.log.Error("load relay traffic totals failed", "inbound_id", inbID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	out := make([]forwardDTO, 0, len(relays))
	for _, f := range relays {
		out = append(out, s.toForwardDTO(f, todayMap[f.ID], monthMap[f.ID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"relays": out})
}

func (s *Server) handleCreateInboundRelays(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	inbID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	inb, err := s.store.GetInbound(ctx, inbID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("get inbound for create relays failed", "inbound_id", inbID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Items []struct {
			NodeID int64  `json:"node_id"`
			Port   int    `json:"port"`
			Listen string `json:"listen"`
			Name   string `json:"name"`
		} `json:"items"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Items) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "items must not be empty")
		return
	}

	items := make([]store.RelayCreateItem, 0, len(req.Items))
	for i, it := range req.Items {
		if it.NodeID <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("items[%d].node_id is required", i))
			return
		}
		if it.Port < 0 || it.Port > 65535 {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("items[%d].port must be 0 or between 1 and 65535", i))
			return
		}
		listen := strings.TrimSpace(it.Listen)
		if listen != "" {
			if _, err := netip.ParseAddr(listen); err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("items[%d].listen must be a valid IP address", i))
				return
			}
		}
		items = append(items, store.RelayCreateItem{
			NodeID: it.NodeID,
			Port:   it.Port,
			Listen: listen,
			Name:   strings.TrimSpace(it.Name),
		})
	}

	created, affectedNodes, err := s.store.CreateRelayForwards(ctx, inbID, items)
	if err != nil {
		s.writeRelayError(w, err, "create inbound relays failed", inbID)
		return
	}

	for _, nid := range affectedNodes {
		s.hub.NotifyConfigChanged(nid)
	}

	createdIDs := make([]int64, 0, len(created))
	out := make([]forwardDTO, 0, len(created))
	for _, f := range created {
		createdIDs = append(createdIDs, f.ID)
		out = append(out, s.toForwardDTO(f, store.TrafficPair{}, store.TrafficPair{}))
	}
	s.audit(ctx, admin.Username, "relay.create", inb.Tag, map[string]any{
		"inbound_id":  inb.ID,
		"forward_ids": createdIDs,
		"relay_nodes": affectedNodes,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, map[string]any{"relays": out})
}

func (s *Server) handleSuggestRelayPorts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	inbID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	rawIDs := strings.TrimSpace(r.URL.Query().Get("node_ids"))
	if rawIDs == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "node_ids query parameter is required")
		return
	}
	var nodeIDs []int64
	seen := make(map[int64]bool)
	for _, part := range strings.Split(rawIDs, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.ParseInt(part, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_ids")
			return
		}
		if !seen[v] {
			seen[v] = true
			nodeIDs = append(nodeIDs, v)
		}
	}
	if len(nodeIDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "node_ids must contain at least one valid node id")
		return
	}

	suggestions, err := s.store.SuggestRelayPorts(ctx, inbID, nodeIDs)
	if err != nil {
		s.writeRelayError(w, err, "suggest relay ports failed", inbID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suggestions": suggestions})
}

func (s *Server) handleConvertForwardToRelay(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	fwdID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid forward id")
		return
	}
	var req struct {
		InboundID int64 `json:"inbound_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.InboundID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "inbound_id is required")
		return
	}

	updated, err := s.store.ConvertForwardToRelay(ctx, fwdID, req.InboundID)
	if err != nil {
		s.writeRelayError(w, err, "convert forward to relay failed", fwdID)
		return
	}

	s.hub.NotifyConfigChanged(updated.NodeID)
	s.audit(ctx, admin.Username, "forward.convert_to_relay", fmt.Sprintf("%s/%s", updated.NodeName, updated.Name), map[string]any{
		"forward_id": updated.ID,
		"inbound_id": req.InboundID,
		"node_id":    updated.NodeID,
	}, clientIPString(r))

	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, _ := s.store.ForwardTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	writeJSON(w, http.StatusOK, s.toForwardDTO(updated, todayMap[updated.ID], monthMap[updated.ID]))
}

func (s *Server) writeRelayError(w http.ResponseWriter, err error, logMsg string, refID int64) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, store.ErrRelayUnsupported):
		writeError(w, http.StatusBadRequest, "relay_unsupported", err.Error())
	case errors.Is(err, store.ErrRelaySameNode):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, store.ErrRelayConvertTarget):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, store.ErrNoFreePort):
		writeError(w, http.StatusBadRequest, "no_free_port", err.Error())
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, store.ErrPortConflict):
		var pce *store.PortConflictError
		if errors.As(err, &pce) {
			writeError(w, http.StatusConflict, "port_conflict", pce.Error())
		} else {
			writeError(w, http.StatusConflict, "port_conflict", err.Error())
		}
	default:
		s.log.Error(logMsg, "id", refID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}
