package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

func (s *Server) registerSubNodeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sub-nodes", s.handleListSubNodes)
	mux.HandleFunc("PUT /api/sub-nodes/reorder", s.handleReorderSubNodes)
	mux.HandleFunc("PUT /api/sub-nodes/batch-visible", s.handleBatchSubNodesVisible)
	mux.HandleFunc("POST /api/sub-nodes/regenerate-names", s.handleRegenerateSubNodeNames)
	mux.HandleFunc("PUT /api/sub-nodes/{id}", s.handleUpdateSubNode)
	mux.HandleFunc("GET /api/users/{id}/sub-nodes", s.handleListUserSubNodes)
}

func (s *Server) handleListSubNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.SubNodeFilter
	if raw := strings.TrimSpace(q.Get("node_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		f.NodeID = v
	}
	if raw := strings.TrimSpace(q.Get("inbound_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound_id")
			return
		}
		f.InboundID = v
	}
	if raw := strings.TrimSpace(q.Get("kind")); raw != "" {
		if raw != store.SubNodeKindDirect && raw != store.SubNodeKindRelay && raw != store.SubNodeKindExternal {
			writeError(w, http.StatusBadRequest, "bad_request", "kind must be direct, relay, or external")
			return
		}
		f.Kind = raw
	}
	if raw := strings.TrimSpace(q.Get("visible")); raw != "" {
		switch strings.ToLower(raw) {
		case "true", "1":
			b := true
			f.Visible = &b
		case "false", "0":
			b := false
			f.Visible = &b
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "visible must be true or false")
			return
		}
	}

	items, err := s.store.ListSubNodes(r.Context(), f)
	if err != nil {
		s.serverError(w, r, "handleListSubNodes", err)
		return
	}
	s.populateSubNodeNames(r.Context(), items)
	writeJSON(w, http.StatusOK, map[string]any{"sub_nodes": items})
}

func (s *Server) nodeCountryResolver() subscription.NodeCountryResolver {
	return subscription.NewCachedNodeCountryResolver(s.ipgeo)
}

func (s *Server) populateSubNodeNames(ctx context.Context, items []store.SubNode) {
	if len(items) == 0 {
		return
	}
	directTmpl, _ := s.store.GetSetting(ctx, subscription.SettingNameTemplateDirect)
	relayTmpl, _ := s.store.GetSetting(ctx, subscription.SettingNameTemplateRelay)
	resolver := s.nodeCountryResolver()
	for i := range items {
		items[i].DefaultName, items[i].DisplayName = subscription.RenderSubNodeNamesWithResolver(items[i], directTmpl, relayTmpl, resolver)
	}
}

func (s *Server) handleUpdateSubNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid sub_node id")
		return
	}
	var req struct {
		Visible *bool   `json:"visible"`
		Sort    *int    `json:"sort"`
		Name    *string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Visible == nil && req.Sort == nil && req.Name == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "visible, sort, or name is required")
		return
	}
	if req.Name != nil {
		validated, err := store.ValidateSubNodeName(*req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", strings.TrimPrefix(err.Error(), store.ErrInvalidSubNodeName.Error()+": "))
			return
		}
		req.Name = &validated
	}

	updated, err := s.store.UpdateSubNode(r.Context(), id, req.Visible, req.Sort, req.Name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "sub_node not found")
			return
		}
		if errors.Is(err, store.ErrInvalidSubNodeName) {
			writeError(w, http.StatusBadRequest, "bad_request", strings.TrimPrefix(err.Error(), store.ErrInvalidSubNodeName.Error()+": "))
			return
		}
		s.serverError(w, r, "handleUpdateSubNode", err)
		return
	}
	items := []store.SubNode{updated}
	s.populateSubNodeNames(r.Context(), items)
	updated = items[0]

	auditDetail := map[string]any{
		"sub_node_id": id,
		"kind":        updated.Kind,
		"inbound_id":  updated.InboundID,
		"visible":     updated.Visible,
		"sort":        updated.Sort,
		"name":        updated.Name,
	}
	s.audit(r.Context(), admin.Username, "sub_node.update", strconv.FormatInt(id, 10), auditDetail, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleReorderSubNodes(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Items []store.SubNodeSortItem `json:"items"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Items) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "items is required")
		return
	}
	if len(req.Items) > 2000 {
		writeError(w, http.StatusBadRequest, "bad_request", "too many items")
		return
	}
	if err := s.store.ReorderSubNodes(r.Context(), req.Items); err != nil {
		s.serverError(w, r, "handleReorderSubNodes", err)
		return
	}
	s.audit(r.Context(), admin.Username, "sub_node.reorder", "batch", map[string]any{
		"count": len(req.Items),
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBatchSubNodesVisible(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		IDs     []int64 `json:"ids"`
		Visible bool    `json:"visible"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "ids is required")
		return
	}
	if len(req.IDs) > 2000 {
		writeError(w, http.StatusBadRequest, "bad_request", "too many ids")
		return
	}
	n, err := s.store.BatchSetSubNodesVisible(r.Context(), req.IDs, req.Visible)
	if err != nil {
		s.serverError(w, r, "handleBatchSubNodesVisible", err)
		return
	}
	s.audit(r.Context(), admin.Username, "sub_node.batch_visible", "batch", map[string]any{
		"count":   n,
		"visible": req.Visible,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": n})
}

func (s *Server) handleListUserSubNodes(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if _, err := s.store.GetUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleListUserSubNodes", err)
		return
	}
	items, err := s.store.ListAuthorizedSubNodesForUser(r.Context(), id)
	if err != nil {
		s.serverError(w, r, "handleListUserSubNodes", err)
		return
	}
	// 过滤掉绑定给其他用户的外部入口订阅节点
	filtered := items[:0]
	for _, it := range items {
		if it.Kind == store.SubNodeKindExternal && it.ExtEntryUserID != nil && *it.ExtEntryUserID > 0 && *it.ExtEntryUserID != id {
			continue
		}
		filtered = append(filtered, it)
	}
	items = filtered
	if userPorts, err := s.store.ListUserPortsByUser(r.Context(), id); err == nil && len(userPorts) > 0 {
		for i := range items {
			if up, ok := userPorts[items[i].InboundID]; ok && up > 0 {
				items[i].UserPort = up
				if items[i].Kind == store.SubNodeKindRelay && items[i].InboundPort > 0 && items[i].InboundPortEnd > items[i].InboundPort && items[i].ForwardPort > 0 {
					mapped := items[i].ForwardPort + (up - items[i].InboundPort)
					if mapped >= 1 && mapped <= 65535 {
						items[i].MappedPort = mapped
					}
				} else if items[i].Kind == store.SubNodeKindExternal && items[i].InboundPort > 0 && items[i].InboundPortEnd > items[i].InboundPort && items[i].ExtEntryPort > 0 {
					if items[i].ExtEntryUserID != nil && *items[i].ExtEntryUserID > 0 {
						items[i].MappedPort = items[i].ExtEntryPort
					} else {
						mapped := items[i].ExtEntryPort + (up - items[i].InboundPort)
						if mapped >= 1 && mapped <= 65535 {
							items[i].MappedPort = mapped
						}
					}
				}
			}
		}
	}
	s.populateSubNodeNames(r.Context(), items)
	writeJSON(w, http.StatusOK, map[string]any{"sub_nodes": items})
}
