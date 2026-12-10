package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func toProbeTargetDTO(t store.ProbeTarget, nodeNames map[int64]string) probeTargetDTO {
	dto := probeTargetDTO{
		ID:        t.ID,
		Name:      t.Name,
		Kind:      t.Kind,
		NodeID:    t.NodeID,
		Addr:      t.Addr,
		Enabled:   t.Enabled,
		CreatedAt: t.CreatedAt,
	}
	if t.NodeID != nil {
		dto.NodeName = nodeNames[*t.NodeID]
	}
	if _, portStr, err := net.SplitHostPort(t.Addr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			dto.Port = p
		}
	}
	return dto
}

func (s *Server) resolveProbeTargetInput(ctx context.Context, kind string, nodeID *int64, addr string, port int) (resolvedNodeID *int64, resolvedAddr string, errMsg string, status int) {
	switch kind {
	case store.ProbeKindNode:
		if nodeID == nil || *nodeID <= 0 {
			return nil, "", "node_id is required when kind=node", http.StatusBadRequest
		}
		targetNode, err := s.store.GetNode(ctx, *nodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, "", "target node not found", http.StatusNotFound
			}
			return nil, "", "internal server error", http.StatusInternalServerError
		}
		if strings.TrimSpace(targetNode.Address) == "" {
			return nil, "", "target node has empty address", http.StatusBadRequest
		}
		p := port
		if p == 0 && addr != "" {
			if _, pStr, err := net.SplitHostPort(addr); err == nil {
				p, _ = strconv.Atoi(pStr)
			} else if pv, err := strconv.Atoi(strings.TrimSpace(addr)); err == nil {
				p = pv
			}
		}
		if p < 1 || p > 65535 {
			return nil, "", "port must be between 1 and 65535", http.StatusBadRequest
		}
		nid := *nodeID
		return &nid, net.JoinHostPort(targetNode.Address, strconv.Itoa(p)), "", 0

	case store.ProbeKindCustom:
		if nodeID != nil && *nodeID != 0 {
			return nil, "", "node_id must not be set when kind=custom", http.StatusBadRequest
		}
		addr = strings.TrimSpace(addr)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil || strings.TrimSpace(host) == "" {
			return nil, "", "addr must be host:port", http.StatusBadRequest
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, "", "addr port must be between 1 and 65535", http.StatusBadRequest
		}
		return nil, net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(p)), "", 0

	default:
		return nil, "", "kind must be 'node' or 'custom'", http.StatusBadRequest
	}
}

func (s *Server) handleListProbeTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.store.ListProbeTargets(r.Context())
	if err != nil {
		s.log.Error("list probe targets failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	nodes, _ := s.store.ListNodes(r.Context())
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	out := make([]probeTargetDTO, 0, len(targets))
	for _, t := range targets {
		out = append(out, toProbeTargetDTO(t, nodeNames))
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

func (s *Server) handleCreateProbeTarget(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		NodeID  *int64 `json:"node_id"`
		Addr    string `json:"addr"`
		Port    int    `json:"port"`
		Enabled *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Kind = strings.TrimSpace(req.Kind)
	if req.Name == "" || len(req.Name) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required (1-128 chars)")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	resolvedNodeID, resolvedAddr, errMsg, status := s.resolveProbeTargetInput(r.Context(), req.Kind, req.NodeID, req.Addr, req.Port)
	if status != 0 {
		code := "bad_request"
		if status == http.StatusNotFound {
			code = "not_found"
		} else if status == http.StatusInternalServerError {
			code = "internal_error"
		}
		writeError(w, status, code, errMsg)
		return
	}

	if enabled {
		curEnabled, err := s.store.ListEnabledProbeTargets(r.Context())
		if err != nil {
			s.log.Error("count enabled probe targets failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if len(curEnabled) >= store.MaxProbeTargets {
			writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("at most %d enabled probe targets allowed", store.MaxProbeTargets))
			return
		}
	}

	created, err := s.store.CreateProbeTarget(r.Context(), req.Name, req.Kind, resolvedNodeID, resolvedAddr, enabled)
	if err != nil {
		s.log.Error("create probe target failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.create", created.Name, map[string]any{
		"target_id": created.ID,
		"kind":      created.Kind,
		"node_id":   created.NodeID,
		"addr":      created.Addr,
		"enabled":   created.Enabled,
	}, clientIPString(r))

	nodeNames := map[int64]string{}
	if created.NodeID != nil {
		if n, err := s.store.GetNode(r.Context(), *created.NodeID); err == nil {
			nodeNames[n.ID] = n.Name
		}
	}
	writeJSON(w, http.StatusCreated, toProbeTargetDTO(created, nodeNames))
}

func (s *Server) handleUpdateProbeTarget(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid probe target id")
		return
	}
	existing, err := s.store.GetProbeTarget(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("get probe target for update failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name    *string `json:"name"`
		Kind    *string `json:"kind"`
		NodeID  *int64  `json:"node_id"`
		Addr    *string `json:"addr"`
		Port    *int    `json:"port"`
		Enabled *bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" || len(name) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required (1-128 chars)")
		return
	}
	kind := existing.Kind
	if req.Kind != nil {
		kind = strings.TrimSpace(*req.Kind)
	}
	nodeID := existing.NodeID
	if req.NodeID != nil {
		v := *req.NodeID
		if v == 0 {
			nodeID = nil
		} else {
			nodeID = &v
		}
	}
	if kind == store.ProbeKindCustom {
		nodeID = nil
	}
	addr := existing.Addr
	if req.Addr != nil {
		addr = strings.TrimSpace(*req.Addr)
	}
	port := 0
	if req.Port != nil {
		port = *req.Port
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	resolvedNodeID, resolvedAddr, errMsg, status := s.resolveProbeTargetInput(r.Context(), kind, nodeID, addr, port)
	if status != 0 {
		code := "bad_request"
		if status == http.StatusNotFound {
			code = "not_found"
		} else if status == http.StatusInternalServerError {
			code = "internal_error"
		}
		writeError(w, status, code, errMsg)
		return
	}

	if enabled && !existing.Enabled {
		curEnabled, err := s.store.ListEnabledProbeTargets(r.Context())
		if err != nil {
			s.log.Error("count enabled probe targets failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if len(curEnabled) >= store.MaxProbeTargets {
			writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("at most %d enabled probe targets allowed", store.MaxProbeTargets))
			return
		}
	}

	updated, err := s.store.UpdateProbeTarget(r.Context(), id, name, kind, resolvedNodeID, resolvedAddr, enabled)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("update probe target failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.update", updated.Name, map[string]any{
		"target_id": updated.ID,
		"kind":      updated.Kind,
		"node_id":   updated.NodeID,
		"addr":      updated.Addr,
		"enabled":   updated.Enabled,
	}, clientIPString(r))

	nodeNames := map[int64]string{}
	if updated.NodeID != nil {
		if n, err := s.store.GetNode(r.Context(), *updated.NodeID); err == nil {
			nodeNames[n.ID] = n.Name
		}
	}
	writeJSON(w, http.StatusOK, toProbeTargetDTO(updated, nodeNames))
}

func (s *Server) handleDeleteProbeTarget(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid probe target id")
		return
	}
	existing, err := s.store.GetProbeTarget(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("get probe target for delete failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.DeleteProbeTarget(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("delete probe target failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.delete", existing.Name, map[string]any{
		"target_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
