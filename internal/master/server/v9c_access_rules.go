package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/router"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const defaultPlanAccessRulesDebounce = 1 * time.Second

type accessRulesDebouncer struct {
	mu       sync.Mutex
	timer    *time.Timer
	debounce time.Duration
}

func (s *Server) registerV9CRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/access-rules", s.handleListAccessRules)
	mux.HandleFunc("POST /api/access-rules", s.handleCreateAccessRule)
	mux.HandleFunc("PUT /api/access-rules/{id}", s.handleUpdateAccessRule)
	mux.HandleFunc("DELETE /api/access-rules/{id}", s.handleDeleteAccessRule)
	mux.HandleFunc("POST /api/access-rules/reorder", s.handleReorderAccessRules)
	mux.HandleFunc("POST /api/access-rules/test", s.handleTestAccessRules)
	mux.HandleFunc("GET /api/users/{id}/access-rules", s.handleListUserEffectiveAccessRules)
}

// FilterAccessRulesForCapabilities 按节点能力过滤访问控制规则：
// 不具备 CapAccessRuleDomainRegex 的老版本 Agent 不下发 domain_regex 规则，避免未知类型或行为不一致。
func FilterAccessRulesForCapabilities(apply wire.AccessRulesApply, capabilitiesJSON string) wire.AccessRulesApply {
	if store.NodeHasCapability(capabilitiesJSON, wire.CapAccessRuleDomainRegex) {
		return apply
	}
	hasRegex := false
	for _, r := range apply.Rules {
		if r.MatchType == wire.AccessRuleMatchDomainRegex {
			hasRegex = true
			break
		}
	}
	if !hasRegex {
		return apply
	}
	filtered := make([]wire.AccessRuleSpec, 0, len(apply.Rules))
	for _, r := range apply.Rules {
		if r.MatchType == wire.AccessRuleMatchDomainRegex {
			continue
		}
		filtered = append(filtered, r)
	}
	apply.Rules = filtered
	return apply
}

func (s *Server) pushAccessRulesToNode(ctx context.Context, nodeID int64) {
	if s.hub == nil || s.store == nil {
		return
	}
	apply, err := s.store.BuildAccessRulesApply(ctx)
	if err != nil {
		s.log.Error("build access rules for node failed", "node_id", nodeID, "err", err)
		return
	}
	var capsJSON string
	if node, err := s.store.GetNode(ctx, nodeID); err == nil {
		capsJSON = node.CapabilitiesJSON
	} else {
		s.log.Warn("load node capabilities before pushing access rules failed", "node_id", nodeID, "err", err)
	}
	nodeApply := FilterAccessRulesForCapabilities(apply, capsJSON)
	if err := s.hub.Send(nodeID, wire.TypeAccessRulesApply, nodeApply); err != nil && !errors.Is(err, hub.ErrNodeOffline) {
		s.log.Error("push access rules to node failed", "node_id", nodeID, "revision", nodeApply.Revision, "mode", nodeApply.AccessControlMode, "err", err)
	}
}

func (s *Server) broadcastAccessRules(ctx context.Context) {
	if s.hub == nil || s.store == nil {
		return
	}
	apply, err := s.store.BuildAccessRulesApply(ctx)
	if err != nil {
		s.log.Error("build access rules for broadcast failed", "err", err)
		return
	}
	capsByNode := make(map[int64]string)
	if nodes, err := s.store.ListNodes(ctx); err == nil {
		for _, n := range nodes {
			capsByNode[n.ID] = n.CapabilitiesJSON
		}
	} else {
		s.log.Warn("list nodes for access rules capability filter failed", "err", err)
	}
	for _, nid := range s.hub.OnlineNodeIDs() {
		nodeApply := FilterAccessRulesForCapabilities(apply, capsByNode[nid])
		if err := s.hub.Send(nid, wire.TypeAccessRulesApply, nodeApply); err != nil && !errors.Is(err, hub.ErrNodeOffline) {
			s.log.Error("broadcast access rules to node failed", "node_id", nid, "revision", nodeApply.Revision, "mode", nodeApply.AccessControlMode, "err", err)
		}
	}
}

// schedulePlanAccessRulesPush 防抖触发套餐范围访问控制规则重推（仅当存在启用的按套餐生效规则时才广播）。
func (s *Server) schedulePlanAccessRulesPush() {
	if s == nil || s.hub == nil || s.store == nil {
		return
	}
	s.accessRulesPush.mu.Lock()
	defer s.accessRulesPush.mu.Unlock()
	delay := s.accessRulesPush.debounce
	if delay <= 0 {
		delay = defaultPlanAccessRulesDebounce
	}
	if s.accessRulesPush.timer != nil {
		s.accessRulesPush.timer.Reset(delay)
		return
	}
	s.accessRulesPush.timer = time.AfterFunc(delay, func() {
		s.accessRulesPush.mu.Lock()
		s.accessRulesPush.timer = nil
		s.accessRulesPush.mu.Unlock()

		base := s.baseCtx
		if base == nil {
			base = context.Background()
		}
		if base.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(base, 15*time.Second)
		defer cancel()
		hasPlanRules, err := s.store.HasEnabledPlanAccessRules(ctx)
		if err != nil {
			s.log.Warn("check enabled plan access rules failed", "err", err)
			return
		}
		if !hasPlanRules {
			return
		}
		s.broadcastAccessRules(ctx)
	})
}

func validateAccessRuleInput(matchType, pattern, action, scopeType string, scopeID int64) (string, string, string, string, string) {
	mt := strings.ToLower(strings.TrimSpace(matchType))
	pat := strings.TrimSpace(pattern)
	act := strings.ToLower(strings.TrimSpace(action))
	st := strings.ToLower(strings.TrimSpace(scopeType))
	if act == "" {
		act = wire.AccessRuleActionBlock
	}
	if st == "" {
		st = wire.AccessRuleScopeGlobal
	}
	if act != wire.AccessRuleActionBlock && act != wire.AccessRuleActionLog {
		return "", "", "", "", "action must be block or log"
	}
	switch st {
	case wire.AccessRuleScopeGlobal:
		if scopeID != 0 {
			return "", "", "", "", "scope_id must be 0 for global scope"
		}
	case wire.AccessRuleScopePlan, wire.AccessRuleScopeUser:
		if scopeID <= 0 {
			return "", "", "", "", fmt.Sprintf("scope_id is required for %s scope", st)
		}
	default:
		return "", "", "", "", "scope_type must be global, plan, or user"
	}
	if mt == wire.AccessRuleMatchDomainRegex {
		if pat == "" {
			return "", "", "", "", "正则表达式不能为空"
		}
		if len(pat) > router.MaxAccessDomainRegexLen {
			return "", "", "", "", fmt.Sprintf("正则表达式长度不能超过 %d 个字符", router.MaxAccessDomainRegexLen)
		}
		if _, err := router.CompileAccessDomainRegex(pat); err != nil {
			return "", "", "", "", err.Error()
		}
		return mt, pat, act, st, ""
	}
	if pat == "" || len(pat) > 256 {
		return "", "", "", "", "pattern is required (1-256 chars)"
	}

	switch mt {
	case wire.AccessRuleMatchDomain, wire.AccessRuleMatchDomainSuffix, wire.AccessRuleMatchDomainKeyword:
		pat = strings.TrimSuffix(strings.ToLower(pat), ".")
	case wire.AccessRuleMatchIPCIDR:
		if pfx, err := netip.ParsePrefix(pat); err == nil {
			pat = pfx.Masked().String()
		} else if a, err := netip.ParseAddr(pat); err == nil {
			pat = a.Unmap().String()
		} else {
			return "", "", "", "", fmt.Sprintf("invalid ip_cidr %q", pat)
		}
	case wire.AccessRuleMatchPort:
		if _, err := router.ParseAccessPortRanges(pat); err != nil {
			return "", "", "", "", err.Error()
		}
	case wire.AccessRuleMatchProtocol:
		pat = strings.ToLower(pat)
		switch pat {
		case wire.SniffBitTorrent, wire.SniffTLS, wire.SniffHTTP, wire.SniffQUIC:
		default:
			return "", "", "", "", "protocol must be one of bittorrent, tls, http, quic"
		}
	default:
		return "", "", "", "", "match_type must be one of domain, domain_suffix, domain_keyword, domain_regex, ip_cidr, port, protocol"
	}
	return mt, pat, act, st, ""
}

type unsupportedRegexNode struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	AgentVersion string `json:"agent_version"`
	Online       bool   `json:"online"`
}

func (s *Server) handleListAccessRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListAccessRules(r.Context())
	if err != nil {
		s.serverError(w, r, "handleListAccessRules", err)
		return
	}
	unsupported := make([]unsupportedRegexNode, 0)
	if nodes, err := s.store.ListNodes(r.Context()); err == nil {
		for _, n := range nodes {
			online := s.hub != nil && s.hub.Online(n.ID)
			if !online && n.LastSeenAt == 0 {
				continue
			}
			if !store.NodeHasCapability(n.CapabilitiesJSON, wire.CapAccessRuleDomainRegex) {
				unsupported = append(unsupported, unsupportedRegexNode{
					ID:           n.ID,
					Name:         n.Name,
					AgentVersion: n.AgentVersion,
					Online:       online,
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":                   rules,
		"unsupported_regex_nodes": unsupported,
	})
}

func (s *Server) handleCreateAccessRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	var req struct {
		Name      string `json:"name"`
		MatchType string `json:"match_type"`
		Pattern   string `json:"pattern"`
		Action    string `json:"action"`
		ScopeType string `json:"scope_type"`
		ScopeID   int64  `json:"scope_id"`
		Priority  *int   `json:"priority"`
		Enabled   *bool  `json:"enabled"`
		Remark    string `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	mt, pat, act, st, errMsg := validateAccessRuleInput(req.MatchType, req.Pattern, req.Action, req.ScopeType, req.ScopeID)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}
	prio := 100
	if req.Priority != nil {
		prio = *req.Priority
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	name := strings.TrimSpace(req.Name)
	remark := strings.TrimSpace(req.Remark)
	if len([]rune(name)) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name too long (max 128 chars)")
		return
	}
	if len([]rune(remark)) > 1024 {
		writeError(w, http.StatusBadRequest, "bad_request", "remark too long (max 1024 chars)")
		return
	}
	created, err := s.store.CreateAccessRule(ctx, store.AccessRule{
		Name:      name,
		MatchType: mt,
		Pattern:   pat,
		Action:    act,
		ScopeType: st,
		ScopeID:   req.ScopeID,
		Priority:  prio,
		Enabled:   enabled,
		Remark:    remark,
	})
	if err != nil {
		s.serverError(w, r, "handleCreateAccessRule", err)
		return
	}

	s.broadcastAccessRules(ctx)
	s.audit(ctx, admin.Username, "access_rule.create", created.Pattern, map[string]any{
		"rule_id":    created.ID,
		"match_type": created.MatchType,
		"action":     created.Action,
		"scope_type": created.ScopeType,
		"scope_id":   created.ScopeID,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateAccessRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid rule id")
		return
	}
	existing, err := s.store.GetAccessRule(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "access rule not found")
			return
		}
		s.serverError(w, r, "handleUpdateAccessRule", err)
		return
	}

	var req struct {
		Name      *string `json:"name"`
		MatchType *string `json:"match_type"`
		Pattern   *string `json:"pattern"`
		Action    *string `json:"action"`
		ScopeType *string `json:"scope_type"`
		ScopeID   *int64  `json:"scope_id"`
		Priority  *int    `json:"priority"`
		Enabled   *bool   `json:"enabled"`
		Remark    *string `json:"remark"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Name != nil {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.MatchType != nil {
		existing.MatchType = *req.MatchType
	}
	if req.Pattern != nil {
		existing.Pattern = *req.Pattern
	}
	if req.Action != nil {
		existing.Action = *req.Action
	}
	if req.ScopeType != nil {
		existing.ScopeType = *req.ScopeType
	}
	if req.ScopeID != nil {
		existing.ScopeID = *req.ScopeID
	}
	if req.Priority != nil {
		existing.Priority = *req.Priority
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.Remark != nil {
		existing.Remark = strings.TrimSpace(*req.Remark)
	}

	if len([]rune(existing.Name)) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name too long (max 128 chars)")
		return
	}
	if len([]rune(existing.Remark)) > 1024 {
		writeError(w, http.StatusBadRequest, "bad_request", "remark too long (max 1024 chars)")
		return
	}

	mt, pat, act, st, errMsg := validateAccessRuleInput(existing.MatchType, existing.Pattern, existing.Action, existing.ScopeType, existing.ScopeID)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}
	existing.MatchType = mt
	existing.Pattern = pat
	existing.Action = act
	existing.ScopeType = st

	updated, err := s.store.UpdateAccessRule(ctx, existing)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "access rule not found")
			return
		}
		s.serverError(w, r, "handleUpdateAccessRule", err)
		return
	}

	s.broadcastAccessRules(ctx)
	s.audit(ctx, admin.Username, "access_rule.update", updated.Pattern, map[string]any{
		"rule_id": updated.ID,
		"enabled": updated.Enabled,
		"action":  updated.Action,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteAccessRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid rule id")
		return
	}
	existing, err := s.store.GetAccessRule(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "access rule not found")
			return
		}
		s.serverError(w, r, "handleDeleteAccessRule", err)
		return
	}
	if err := s.store.DeleteAccessRule(ctx, id); err != nil {
		s.serverError(w, r, "handleDeleteAccessRule", err)
		return
	}

	s.broadcastAccessRules(ctx)
	s.audit(ctx, admin.Username, "access_rule.delete", existing.Pattern, map[string]any{"rule_id": id}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleReorderAccessRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "ids must be a non-empty array")
		return
	}
	if err := s.store.ReorderAccessRules(ctx, req.IDs); err != nil {
		s.serverError(w, r, "handleReorderAccessRules", err)
		return
	}
	s.broadcastAccessRules(ctx)
	s.audit(ctx, admin.Username, "access_rule.reorder", "access_rules", map[string]any{"ids": req.IDs}, clientIPString(r))
	rules, err := s.store.ListAccessRules(ctx)
	if err != nil {
		s.serverError(w, r, "handleReorderAccessRules", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleTestAccessRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		UserID   int64  `json:"user_id"`
		Host     string `json:"host"`
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Port < 0 || req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "bad_request", "port must be between 0 and 65535")
		return
	}

	var rules []store.AccessRule
	var err error
	if req.UserID > 0 {
		rules, err = s.store.ListEffectiveAccessRulesForUser(ctx, req.UserID)
	} else {
		all, lerr := s.store.ListAccessRules(ctx)
		err = lerr
		for _, item := range all {
			if item.Enabled {
				rules = append(rules, item)
			}
		}
	}
	if err != nil {
		s.serverError(w, r, "handleTestAccessRules", err)
		return
	}

	for _, item := range rules {
		sp := wire.AccessRuleSpec{
			ID:        item.ID,
			Name:      item.Name,
			MatchType: item.MatchType,
			Pattern:   item.Pattern,
			Action:    item.Action,
			Priority:  item.Priority,
			AllUsers:  true,
		}
		if router.MatchSingleAccessRule(sp, req.Host, req.IP, uint16(req.Port), req.Protocol) {
			cp := item
			writeJSON(w, http.StatusOK, map[string]any{
				"matched": true,
				"rule":    &cp,
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"matched": false,
		"rule":    nil,
	})
}

func (s *Server) handleListUserEffectiveAccessRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if _, err := s.store.GetUser(ctx, userID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleListUserEffectiveAccessRules", err)
		return
	}
	rules, err := s.store.ListEffectiveAccessRulesForUser(ctx, userID)
	if err != nil {
		s.serverError(w, r, "handleListUserEffectiveAccessRules", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}
