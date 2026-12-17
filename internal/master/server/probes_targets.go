package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func toProbeTargetDTO(t store.ProbeTarget, nodes []store.Node, nodeNames map[int64]string) probeTargetDTO {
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
	for _, n := range nodes {
		if store.IsProbeTargetSelf(n, t) {
			dto.SelfNodeIDs = append(dto.SelfNodeIDs, n.ID)
		}
	}
	return dto
}

func (s *Server) resolveProbeTargetInput(ctx context.Context, kind string, nodeID *int64, addr string, port int) (resolvedNodeID *int64, resolvedAddr string, errMsg string, status int, internalErr error) {
	switch kind {
	case store.ProbeKindNode:
		if nodeID == nil || *nodeID <= 0 {
			return nil, "", "node_id is required when kind=node", http.StatusBadRequest, nil
		}
		targetNode, err := s.store.GetNode(ctx, *nodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, "", "target node not found", http.StatusNotFound, nil
			}
			return nil, "", "internal server error", http.StatusInternalServerError, err
		}
		if strings.TrimSpace(targetNode.Address) == "" {
			return nil, "", "target node has empty address", http.StatusBadRequest, nil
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
			return nil, "", "port must be between 1 and 65535", http.StatusBadRequest, nil
		}
		nid := *nodeID
		return &nid, net.JoinHostPort(targetNode.Address, strconv.Itoa(p)), "", 0, nil

	case store.ProbeKindCustom:
		if nodeID != nil && *nodeID != 0 {
			return nil, "", "node_id must not be set when kind=custom", http.StatusBadRequest, nil
		}
		canon, err := store.CanonicalProbeAddr(addr)
		if err != nil {
			return nil, "", err.Error(), http.StatusBadRequest, nil
		}
		return nil, canon, "", 0, nil

	default:
		return nil, "", "kind must be 'node' or 'custom'", http.StatusBadRequest, nil
	}
}

func (s *Server) handleListProbeTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.store.ListProbeTargets(r.Context())
	if err != nil {
		s.serverError(w, r, "handleListProbeTargets", err)
		return
	}
	nodes, _ := s.store.ListNodes(r.Context())
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	out := make([]probeTargetDTO, 0, len(targets))
	for _, t := range targets {
		out = append(out, toProbeTargetDTO(t, nodes, nodeNames))
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

func (s *Server) handleCreateProbeTargetsBatch(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Targets []struct {
			Name string `json:"name"`
			Addr string `json:"addr"`
		} `json:"targets"`
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式错误")
		return
	}
	if len(req.Targets) < 1 || len(req.Targets) > store.MaxProbeTargets {
		writeError(w, http.StatusBadRequest, "bad_request",
			fmt.Sprintf("单次批量添加的目标数量须为 1–%d 个", store.MaxProbeTargets))
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	batchItems := make([]store.ProbeBatchItem, 0, len(req.Targets))
	for i, item := range req.Targets {
		_, resolvedAddr, errMsg, status, ierr := s.resolveProbeTargetInput(r.Context(), store.ProbeKindCustom, nil, item.Addr, 0)
		if status != 0 {
			if status == http.StatusInternalServerError {
				s.serverError(w, r, "handleCreateProbeTargetsBatch", ierr)
				return
			}
			writeError(w, status, "bad_request", fmt.Sprintf("第 %d 行：%s", i+1, errMsg))
			return
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			if host, _, err := net.SplitHostPort(resolvedAddr); err == nil && host != "" {
				name = host
			} else {
				name = resolvedAddr
			}
		}
		if utf8.RuneCountInString(name) > 128 {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("第 %d 行：名称长度不能超过 128 个字符", i+1))
			return
		}
		batchItems = append(batchItems, store.ProbeBatchItem{
			Name: name,
			Addr: resolvedAddr,
		})
	}

	created, err := s.store.CreateProbeTargetsBatch(r.Context(), batchItems, enabled)
	if err != nil {
		var be *store.ProbeBatchError
		if errors.As(err, &be) {
			switch be.Code {
			case "duplicate_existing":
				writeError(w, http.StatusConflict, "conflict", be.Error())
			case "limit_exceeded":
				writeError(w, http.StatusBadRequest, "limit_exceeded", be.Error())
			default:
				writeError(w, http.StatusBadRequest, "bad_request", be.Error())
			}
			return
		}
		s.serverError(w, r, "handleCreateProbeTargetsBatch", err)
		return
	}

	s.applyChangeAll(r.Context())

	ids := make([]int64, 0, len(created))
	addrs := make([]string, 0, len(created))
	for _, t := range created {
		ids = append(ids, t.ID)
		addrs = append(addrs, t.Addr)
	}
	s.audit(r.Context(), admin.Username, "probe_target.batch_create", fmt.Sprintf("%d targets", len(created)), map[string]any{
		"count":      len(created),
		"enabled":    enabled,
		"target_ids": ids,
		"addrs":      addrs,
	}, clientIPString(r))

	nodes, _ := s.store.ListNodes(r.Context())
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	out := make([]probeTargetDTO, 0, len(created))
	for _, t := range created {
		out = append(out, toProbeTargetDTO(t, nodes, nodeNames))
	}
	writeJSON(w, http.StatusCreated, map[string]any{"targets": out})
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
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required (1-128 chars)")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	resolvedNodeID, resolvedAddr, errMsg, status, ierr := s.resolveProbeTargetInput(r.Context(), req.Kind, req.NodeID, req.Addr, req.Port)
	if status != 0 {
		if status == http.StatusInternalServerError {
			s.serverError(w, r, "handleCreateProbeTarget", ierr)
			return
		}
		code := "bad_request"
		if status == http.StatusNotFound {
			code = "not_found"
		}
		writeError(w, status, code, errMsg)
		return
	}

	if enabled {
		curEnabled, err := s.store.ListEnabledProbeTargets(r.Context())
		if err != nil {
			s.serverError(w, r, "handleCreateProbeTarget", err)
			return
		}
		if len(curEnabled) >= store.MaxProbeTargets {
			writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("at most %d enabled probe targets allowed", store.MaxProbeTargets))
			return
		}
	}

	created, err := s.store.CreateProbeTarget(r.Context(), req.Name, req.Kind, resolvedNodeID, resolvedAddr, enabled)
	if err != nil {
		s.serverError(w, r, "handleCreateProbeTarget", err)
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

	nodes, _ := s.store.ListNodes(r.Context())
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	writeJSON(w, http.StatusCreated, toProbeTargetDTO(created, nodes, nodeNames))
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
		s.serverError(w, r, "handleUpdateProbeTarget", err)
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
	if name == "" || utf8.RuneCountInString(name) > 128 {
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

	resolvedNodeID, resolvedAddr, errMsg, status, ierr := s.resolveProbeTargetInput(r.Context(), kind, nodeID, addr, port)
	if status != 0 {
		if status == http.StatusInternalServerError {
			s.serverError(w, r, "handleUpdateProbeTarget", ierr)
			return
		}
		code := "bad_request"
		if status == http.StatusNotFound {
			code = "not_found"
		}
		writeError(w, status, code, errMsg)
		return
	}

	if enabled && !existing.Enabled {
		curEnabled, err := s.store.ListEnabledProbeTargets(r.Context())
		if err != nil {
			s.serverError(w, r, "handleUpdateProbeTarget", err)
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
		s.serverError(w, r, "handleUpdateProbeTarget", err)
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

	nodes, _ := s.store.ListNodes(r.Context())
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	writeJSON(w, http.StatusOK, toProbeTargetDTO(updated, nodes, nodeNames))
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
		s.serverError(w, r, "handleDeleteProbeTarget", err)
		return
	}
	if err := s.store.DeleteProbeTarget(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.serverError(w, r, "handleDeleteProbeTarget", err)
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.delete", existing.Name, map[string]any{
		"target_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
