package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type nodeDTO struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Address      string          `json:"address"`
	Enabled      bool            `json:"enabled"`
	Online       bool            `json:"online"`
	AgentVersion string          `json:"agent_version"`
	SysInfo      json.RawMessage `json:"sysinfo"`
	LastSeenAt   int64           `json:"last_seen_at"`
	Revision     int64           `json:"revision"`
	AppliedRev   int64           `json:"applied_rev"`
	Sort         int             `json:"sort"`
	CreatedAt    int64           `json:"created_at"`
	UpdatedAt    int64           `json:"updated_at"`
	Status       *wire.Heartbeat `json:"status"`
}

func (s *Server) toNodeDTO(n store.Node) nodeDTO {
	sysInfo := json.RawMessage(n.SysInfoJSON)
	if len(sysInfo) == 0 || !json.Valid(sysInfo) {
		sysInfo = json.RawMessage("{}")
	}
	var online bool
	var status *wire.Heartbeat
	if st, ok := s.hub.Status(n.ID); ok && st.Online {
		online = true
		status = st.Heartbeat
	}
	return nodeDTO{
		ID:           n.ID,
		Name:         n.Name,
		Address:      n.Address,
		Enabled:      n.Enabled,
		Online:       online,
		AgentVersion: n.AgentVersion,
		SysInfo:      sysInfo,
		LastSeenAt:   n.LastSeenAt,
		Revision:     n.Revision,
		AppliedRev:   n.AppliedRev,
		Sort:         n.Sort,
		CreatedAt:    n.CreatedAt,
		UpdatedAt:    n.UpdatedAt,
		Status:       status,
	}
}

func (s *Server) publicBaseURL(r *http.Request) string {
	base := s.cfg.PublicURL
	if base == "" {
		scheme := "http"
		if s.auth.IsSecureRequest(r) {
			scheme = "https"
		}
		host := r.Host
		if host == "" {
			host = s.cfg.Listen
		}
		base = scheme + "://" + host
	}
	bp := s.cfg.BasePath
	if bp == "/" {
		bp = ""
	}
	return strings.TrimRight(base, "/") + bp
}

func (s *Server) installCommand(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSL %s/dl/install-agent.sh | bash -s -- --master %s --token %s", base, base, token)
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		s.log.Error("list nodes failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]nodeDTO, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, s.toNodeDTO(n))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name    string `json:"name"`
		Address string `json:"address"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Address = strings.TrimSpace(req.Address)
	if req.Name == "" || req.Address == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name and address are required")
		return
	}

	token, err := auth.RandomToken()
	if err != nil {
		s.log.Error("generate node token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	node, err := s.store.CreateNode(r.Context(), req.Name, req.Address, auth.HashToken(token))
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "node name already exists")
			return
		}
		s.log.Error("create node failed", "name", req.Name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.audit(r.Context(), admin.Username, "node.create", node.Name, map[string]any{
		"node_id": node.ID,
		"address": node.Address,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, map[string]any{
		"node":            s.toNodeDTO(node),
		"token":           token,
		"install_command": s.installCommand(r, token),
	})
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, s.toNodeDTO(node))
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	existing, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for update failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name    *string `json:"name"`
		Address *string `json:"address"`
		Enabled *bool   `json:"enabled"`
		Sort    *int    `json:"sort"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	address := existing.Address
	if req.Address != nil {
		address = strings.TrimSpace(*req.Address)
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	sort := existing.Sort
	if req.Sort != nil {
		sort = *req.Sort
	}
	if name == "" || address == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name and address cannot be empty")
		return
	}

	updated, err := s.store.UpdateNode(r.Context(), id, name, address, enabled, sort)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "node name already exists")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("update node failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	if !updated.Enabled {
		s.hub.Kick(updated.ID)
	}

	s.audit(r.Context(), admin.Username, "node.update", updated.Name, map[string]any{
		"node_id": updated.ID,
		"address": updated.Address,
		"enabled": updated.Enabled,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, s.toNodeDTO(updated))
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	existing, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for delete failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.DeleteNode(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("delete node failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.hub.Forget(id)
	s.audit(r.Context(), admin.Username, "node.delete", existing.Name, map[string]any{
		"node_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleResetNodeToken(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	existing, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for reset token failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	token, err := auth.RandomToken()
	if err != nil {
		s.log.Error("generate node token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.UpdateNodeTokenHash(r.Context(), id, auth.HashToken(token)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("update node token failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.hub.Kick(id)
	s.audit(r.Context(), admin.Username, "node.reset_token", existing.Name, map[string]any{
		"node_id": id,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"token":           token,
		"install_command": s.installCommand(r, token),
	})
}

func (s *Server) handleNodeStatus(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for status failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	st, _ := s.hub.Status(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"online":        st.Online,
		"heartbeat":     st.Heartbeat,
		"config_result": st.ConfigResult,
	})
}

func (s *Server) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for metrics failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	minutes := 60
	if raw := r.URL.Query().Get("minutes"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid minutes")
			return
		}
		if v > 60 {
			v = 60
		}
		minutes = v
	}
	pts := s.hub.Metrics(id, minutes)
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": id,
		"minutes": minutes,
		"points":  pts,
	})
}

func (s *Server) handleResyncNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for resync failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if !s.hub.Online(id) {
		writeError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}

	s.applyChange(r.Context(), id)
	s.audit(r.Context(), admin.Username, "node.resync", node.Name, map[string]any{
		"node_id": id,
	}, clientIPString(r))

	rev := node.Revision + 1
	if updated, err := s.store.GetNode(r.Context(), id); err == nil {
		rev = updated.Revision
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"revision": rev,
	})
}

func parseIDParam(r *http.Request, name string) (int64, error) {
	raw := r.PathValue(name)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}
