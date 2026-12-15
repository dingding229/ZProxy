package server

import (
	"fmt"
	"net/http"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

const maxSubOrderKeys = 2000

func (s *Server) registerSubOrderRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/portal/sub-order", s.withPortalAuth(s.handlePortalGetSubOrder))
	mux.HandleFunc("PUT /api/portal/sub-order", s.withPortalAuth(s.handlePortalPutSubOrder))
	mux.HandleFunc("DELETE /api/portal/sub-order", s.withPortalAuth(s.handlePortalDeleteSubOrder))
}

type subOrderItemDTO struct {
	Key        string `json:"key"`
	Source     string `json:"source"`
	SourceName string `json:"source_name"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	ServerHost string `json:"server_host,omitempty"`
}

type subOrderRespDTO struct {
	Items      []subOrderItemDTO `json:"items"`
	Customized bool              `json:"customized"`
}

func buildSubOrderItems(nodes []subscription.Node) []subOrderItemDTO {
	items := make([]subOrderItemDTO, 0, len(nodes))
	for _, n := range nodes {
		if n.InfoOnly || n.OrderKey == "" {
			continue
		}
		src := "zproxy"
		srcName := "ZProxy"
		if n.Source == subscription.SourceExternal {
			src = "external"
			srcName = strings.TrimSpace(n.ExtSourceName)
			if srcName == "" {
				srcName = "外部来源"
			}
		}
		items = append(items, subOrderItemDTO{
			Key:        n.OrderKey,
			Source:     src,
			SourceName: srcName,
			Name:       n.Name,
			Type:       n.Protocol,
			ServerHost: n.Server,
		})
	}
	return items
}

func (s *Server) handlePortalGetSubOrder(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	ctx := r.Context()
	nodes, err := s.buildUserNodesWithExternal(ctx, user)
	if err != nil {
		s.serverError(w, r, "handlePortalGetSubOrder", err)
		return
	}
	customized, err := s.store.HasUserSubOrder(ctx, user.ID)
	if err != nil {
		s.serverError(w, r, "handlePortalGetSubOrder", err)
		return
	}
	writeJSON(w, http.StatusOK, subOrderRespDTO{
		Items:      buildSubOrderItems(nodes),
		Customized: customized,
	})
}

func (s *Server) handlePortalPutSubOrder(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	ctx := r.Context()
	var req struct {
		Keys []string `json:"keys"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Keys) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "节点排序列表不能为空")
		return
	}
	if len(req.Keys) > maxSubOrderKeys {
		writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("节点排序数量超过上限（最多 %d 个）", maxSubOrderKeys))
		return
	}

	// 构建当前用户实际拥有的节点集合（仅读本地数据库与缓存，绝不触发外部网络拉取）
	nodes, err := s.buildUserNodesWithExternal(ctx, user)
	if err != nil {
		s.serverError(w, r, "handlePortalPutSubOrder", err)
		return
	}
	validKeys := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if !n.InfoOnly && n.OrderKey != "" {
			validKeys[n.OrderKey] = struct{}{}
		}
	}

	seen := make(map[string]struct{}, len(req.Keys))
	cleaned := make([]string, 0, len(req.Keys))
	for _, rawKey := range req.Keys {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			writeError(w, http.StatusBadRequest, "invalid_key", "节点键不能为空")
			return
		}
		if _, ok := validKeys[k]; !ok {
			writeError(w, http.StatusBadRequest, "invalid_key", "包含无效或不属于当前账号的节点键")
			return
		}
		if _, dup := seen[k]; dup {
			writeError(w, http.StatusBadRequest, "bad_request", "节点排序列表包含重复键")
			return
		}
		seen[k] = struct{}{}
		cleaned = append(cleaned, k)
	}

	if err := s.store.ReplaceUserSubOrder(ctx, user.ID, cleaned); err != nil {
		s.serverError(w, r, "handlePortalPutSubOrder", err)
		return
	}

	s.audit(ctx, "portal:"+user.Name, "portal.sub_order_update", user.Name, map[string]any{
		"user_id": user.ID,
		"count":   len(cleaned),
	}, clientIPString(r))

	// 返回保存后的最新生效顺序（重新构建以确保未包含在 keys 中的新节点按默认顺序追加）
	updatedNodes, err := s.buildUserNodesWithExternal(ctx, user)
	if err != nil {
		s.serverError(w, r, "handlePortalPutSubOrder", err)
		return
	}
	writeJSON(w, http.StatusOK, subOrderRespDTO{
		Items:      buildSubOrderItems(updatedNodes),
		Customized: true,
	})
}

func (s *Server) handlePortalDeleteSubOrder(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	ctx := r.Context()
	if err := s.store.DeleteUserSubOrder(ctx, user.ID); err != nil {
		s.serverError(w, r, "handlePortalDeleteSubOrder", err)
		return
	}
	s.audit(ctx, "portal:"+user.Name, "portal.sub_order_reset", user.Name, map[string]any{
		"user_id": user.ID,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
