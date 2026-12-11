package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"zproxy/internal/core/router"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func toRouteSetDTO(rs store.RouteSet, rules []store.RouteRule) routeSetDTO {
	var sniff wire.SniffingSpec
	if rs.SniffingJSON != "" {
		_ = json.Unmarshal([]byte(rs.SniffingJSON), &sniff)
	}
	rd := make([]routeRuleDTO, 0, len(rules))
	for _, r := range rules {
		cond := json.RawMessage(r.ConditionsJSON)
		if len(cond) == 0 || !json.Valid(cond) {
			cond = json.RawMessage("{}")
		}
		rd = append(rd, routeRuleDTO{
			ID:         r.ID,
			Position:   r.Position,
			Enabled:    r.Enabled,
			Outbound:   r.Outbound,
			Conditions: cond,
			Remark:     r.Remark,
			HitCount:   r.HitCount,
			LastHitAt:  r.LastHitAt,
		})
	}
	return routeSetDTO{
		ID:              rs.ID,
		Name:            rs.Name,
		DefaultOutbound: rs.DefaultOutbound,
		DomainStrategy:  rs.DomainStrategy,
		Sniffing:        sniff,
		Rules:           rd,
		CreatedAt:       rs.CreatedAt,
		UpdatedAt:       rs.UpdatedAt,
	}
}

func normalizeOutboundRef(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == wire.OutboundTagDirect || raw == wire.OutboundTagBlock {
		if raw == "" {
			return wire.OutboundTagDirect, nil
		}
		return raw, nil
	}
	if _, ok := store.ParseOutboundTagID(raw); ok {
		return raw, nil
	}
	if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
		return fmt.Sprintf("out-%d", id), nil
	}
	return "", fmt.Errorf("invalid outbound target %q", raw)
}

func validateRouteRuleConditions(raw json.RawMessage) error {
	var c wire.RoutingRule
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("invalid rule conditions: %w", err)
	}
	hasAny := len(c.InboundTags) > 0 || len(c.UserIDs) > 0 || strings.TrimSpace(c.Network) != "" ||
		strings.TrimSpace(c.Ports) != "" || len(c.Protocols) > 0 ||
		len(c.DomainFull) > 0 || len(c.DomainSuffix) > 0 || len(c.DomainKeyword) > 0 ||
		len(c.DomainRegexp) > 0 || len(c.GeoSite) > 0 || len(c.IPCIDR) > 0 || len(c.GeoIP) > 0
	if !hasAny {
		return errors.New("rule must have at least one non-empty condition")
	}
	if c.Ports != "" {
		if _, err := router.ParsePorts(c.Ports); err != nil {
			return err
		}
	}
	for _, rx := range c.DomainRegexp {
		if _, err := regexp.Compile(rx); err != nil {
			return fmt.Errorf("invalid domain_regexp %q: %w", rx, err)
		}
	}
	for _, cidr := range c.IPCIDR {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			if _, aerr := netip.ParseAddr(strings.TrimSpace(cidr)); aerr != nil {
				return fmt.Errorf("invalid ip_cidr %q", cidr)
			}
		}
	}
	return nil
}

func (s *Server) parseAndValidateRules(ctx context.Context, rawRules []struct {
	ID         int64           `json:"id"`
	Enabled    *bool           `json:"enabled"`
	Outbound   string          `json:"outbound"`
	Conditions json.RawMessage `json:"conditions"`
	Remark     string          `json:"remark"`
}) ([]store.RouteRule, error) {
	out := make([]store.RouteRule, 0, len(rawRules))
	var validOutbounds map[int64]struct{}
	for i, rr := range rawRules {
		obRef, err := normalizeOutboundRef(rr.Outbound)
		if err != nil {
			return nil, fmt.Errorf("rule[%d]: %w", i, err)
		}
		if oid, ok := store.ParseOutboundTagID(obRef); ok {
			if validOutbounds == nil {
				obs, lerr := s.store.ListOutbounds(ctx)
				if lerr != nil {
					return nil, fmt.Errorf("rule[%d]: load outbounds: %w", i, lerr)
				}
				validOutbounds = make(map[int64]struct{}, len(obs))
				for _, ob := range obs {
					validOutbounds[ob.ID] = struct{}{}
				}
			}
			if _, exists := validOutbounds[oid]; !exists {
				return nil, fmt.Errorf("rule[%d]: outbound %s not found", i, obRef)
			}
		}
		if err := validateRouteRuleConditions(rr.Conditions); err != nil {
			return nil, fmt.Errorf("rule[%d]: %w", i, err)
		}
		en := true
		if rr.Enabled != nil {
			en = *rr.Enabled
		}
		out = append(out, store.RouteRule{
			ID:             rr.ID,
			Position:       i + 1,
			Enabled:        en,
			Outbound:       obRef,
			ConditionsJSON: string(rr.Conditions),
			Remark:         strings.TrimSpace(rr.Remark),
		})
	}
	return out, nil
}

func (s *Server) handleListRouteSets(w http.ResponseWriter, r *http.Request) {
	sets, err := s.store.ListRouteSets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	rulesBySet, err := s.store.ListAllRouteRulesGrouped(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]routeSetDTO, 0, len(sets))
	for _, rs := range sets {
		out = append(out, toRouteSetDTO(rs, rulesBySet[rs.ID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"route_sets": out})
}

func (s *Server) handleGetRouteSet(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid route_set id")
		return
	}
	rs, err := s.store.GetRouteSet(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "route set not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	rules, err := s.store.ListRouteRules(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	dto := toRouteSetDTO(rs, rules)
	dto.Warnings = s.computeRouteSetWarnings(r.Context(), rs, rules)
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) computeRouteSetWarnings(ctx context.Context, rs store.RouteSet, rules []store.RouteRule) []routeSetWarningDTO {
	nids, err := s.store.ListNodeIDsByRouteSet(ctx, rs.ID)
	if err != nil || len(nids) == 0 {
		return nil
	}
	obCache := make(map[int64]*store.Outbound)
	getOB := func(tag string) *store.Outbound {
		oid, ok := store.ParseOutboundTagID(tag)
		if !ok {
			return nil
		}
		if cached, exists := obCache[oid]; exists {
			return cached
		}
		ob, err := s.store.GetOutbound(ctx, oid)
		if err != nil {
			obCache[oid] = nil
			return nil
		}
		obCache[oid] = &ob
		return &ob
	}
	var warnings []routeSetWarningDTO
	for _, nid := range nids {
		if ob := getOB(rs.DefaultOutbound); ob != nil && ob.NodeID != nil && *ob.NodeID != nid {
			warnings = append(warnings, routeSetWarningDTO{
				NodeID: nid,
				RuleID: 0,
				Reason: "outbound_unavailable_on_node",
			})
		}
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			if ob := getOB(r.Outbound); ob != nil && ob.NodeID != nil && *ob.NodeID != nid {
				warnings = append(warnings, routeSetWarningDTO{
					NodeID: nid,
					RuleID: r.ID,
					Reason: "outbound_unavailable_on_node",
				})
			}
		}
	}
	return warnings
}

func (s *Server) handleCreateRouteSet(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name            string             `json:"name"`
		DefaultOutbound string             `json:"default_outbound"`
		DomainStrategy  string             `json:"domain_strategy"`
		Sniffing        *wire.SniffingSpec `json:"sniffing"`
		Rules           []struct {
			ID         int64           `json:"id"`
			Enabled    *bool           `json:"enabled"`
			Outbound   string          `json:"outbound"`
			Conditions json.RawMessage `json:"conditions"`
			Remark     string          `json:"remark"`
		} `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	defOut, err := normalizeOutboundRef(req.DefaultOutbound)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if oid, ok := store.ParseOutboundTagID(defOut); ok {
		if _, err := s.store.GetOutbound(r.Context(), oid); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "default_outbound not found")
			return
		}
	}
	rules, err := s.parseAndValidateRules(r.Context(), req.Rules)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sniff := wire.SniffingSpec{Enabled: true}
	if req.Sniffing != nil {
		sniff = *req.Sniffing
	}
	sniffJSON, _ := json.Marshal(sniff)

	rs, gotRules, err := s.store.CreateRouteSet(r.Context(), store.RouteSet{
		Name:            req.Name,
		DefaultOutbound: defOut,
		DomainStrategy:  req.DomainStrategy,
		SniffingJSON:    string(sniffJSON),
	}, rules)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "route set name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "route_set.create", rs.Name, map[string]any{
		"route_set_id": rs.ID,
		"rules_count":  len(gotRules),
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, toRouteSetDTO(rs, gotRules))
}

func (s *Server) handleUpdateRouteSet(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid route_set id")
		return
	}
	existing, err := s.store.GetRouteSet(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "route set not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name            *string            `json:"name"`
		DefaultOutbound *string            `json:"default_outbound"`
		DomainStrategy  *string            `json:"domain_strategy"`
		Sniffing        *wire.SniffingSpec `json:"sniffing"`
		Rules           *[]struct {
			ID         int64           `json:"id"`
			Enabled    *bool           `json:"enabled"`
			Outbound   string          `json:"outbound"`
			Conditions json.RawMessage `json:"conditions"`
			Remark     string          `json:"remark"`
		} `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	next := existing
	if req.Name != nil {
		next.Name = strings.TrimSpace(*req.Name)
	}
	if next.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name cannot be empty")
		return
	}
	if req.DefaultOutbound != nil {
		defOut, err := normalizeOutboundRef(*req.DefaultOutbound)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if oid, ok := store.ParseOutboundTagID(defOut); ok {
			if _, err := s.store.GetOutbound(r.Context(), oid); err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "default_outbound not found")
				return
			}
		}
		next.DefaultOutbound = defOut
	}
	if req.DomainStrategy != nil {
		next.DomainStrategy = *req.DomainStrategy
	}
	if req.Sniffing != nil {
		b, _ := json.Marshal(*req.Sniffing)
		next.SniffingJSON = string(b)
	}

	var rules []store.RouteRule
	if req.Rules != nil {
		rules, err = s.parseAndValidateRules(r.Context(), *req.Rules)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}

	updated, gotRules, err := s.store.UpdateRouteSet(r.Context(), next, rules)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "route set name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	// 触发每节点自动 WARP 注册检查，并递增绑定该路由方案的全部节点 revision 并下发
	if s.warpMgr != nil {
		s.warpMgr.EnsureForRouteSetNodes(r.Context(), updated.ID)
	}
	if nids, err := s.store.ListNodeIDsByRouteSet(r.Context(), updated.ID); err == nil && len(nids) > 0 {
		s.applyChange(r.Context(), nids...)
	}

	s.audit(r.Context(), admin.Username, "route_set.update", updated.Name, map[string]any{
		"route_set_id": updated.ID,
		"rules_count":  len(gotRules),
	}, clientIPString(r))
	dto := toRouteSetDTO(updated, gotRules)
	dto.Warnings = s.computeRouteSetWarnings(r.Context(), updated, gotRules)
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handleDeleteRouteSet(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid route_set id")
		return
	}
	existing, err := s.store.GetRouteSet(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "route set not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.DeleteRouteSet(r.Context(), id); err != nil {
		var inUse *store.RouteSetInUseError
		if errors.As(err, &inUse) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":    "route_set_in_use",
					"message": "route set is in use by nodes",
				},
				"node_ids": inUse.NodeIDs,
			})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "route set not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "route_set.delete", existing.Name, map[string]any{
		"route_set_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleApplyRouteTemplate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid route_set id")
		return
	}
	rs, err := s.store.GetRouteSet(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "route set not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	tplName := strings.TrimSpace(r.PathValue("name"))
	var toAppend []store.RouteRule

	switch tplName {
	case "block_bt":
		cond, _ := json.Marshal(wire.RoutingRule{Protocols: []string{wire.SniffBitTorrent}})
		toAppend = append(toAppend, store.RouteRule{
			Enabled:        true,
			Outbound:       wire.OutboundTagBlock,
			ConditionsJSON: string(cond),
			Remark:         "屏蔽 BitTorrent",
		})

	case "block_private":
		cond, _ := json.Marshal(wire.RoutingRule{
			IPCIDR: []string{
				"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
				"100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
			},
		})
		toAppend = append(toAppend, store.RouteRule{
			Enabled:        true,
			Outbound:       wire.OutboundTagBlock,
			ConditionsJSON: string(cond),
			Remark:         "屏蔽私有与保留地址",
		})

	case "block_cn":
		c1, _ := json.Marshal(wire.RoutingRule{GeoSite: []string{"cn"}})
		c2, _ := json.Marshal(wire.RoutingRule{GeoIP: []string{"cn"}})
		toAppend = append(toAppend,
			store.RouteRule{Enabled: true, Outbound: wire.OutboundTagBlock, ConditionsJSON: string(c1), Remark: "屏蔽回国域名 (geosite:cn)"},
			store.RouteRule{Enabled: true, Outbound: wire.OutboundTagBlock, ConditionsJSON: string(c2), Remark: "屏蔽回国 IP (geoip:cn)"},
		)

	case "streaming_warp":
		var body struct {
			OutboundID int64 `json:"outbound_id"`
		}
		if err := decodeJSON(r, &body); err != nil || body.OutboundID <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "outbound_id is required for streaming_warp template")
			return
		}
		ob, err := s.store.GetOutbound(r.Context(), body.OutboundID)
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		cond, _ := json.Marshal(wire.RoutingRule{
			GeoSite: []string{"netflix", "disney", "openai", "anthropic", "google-gemini"},
		})
		toAppend = append(toAppend, store.RouteRule{
			Enabled:        true,
			Outbound:       ob.Tag(),
			ConditionsJSON: string(cond),
			Remark:         "流媒体与 AI 解锁 (" + ob.Name + ")",
		})

	default:
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown template %q", tplName))
		return
	}

	gotRules, err := s.store.AppendRouteRules(r.Context(), rs.ID, toAppend)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if nids, err := s.store.ListNodeIDsByRouteSet(r.Context(), rs.ID); err == nil && len(nids) > 0 {
		s.applyChange(r.Context(), nids...)
	}
	if tplName == "streaming_warp" && s.warpMgr != nil {
		s.warpMgr.EnsureForRouteSetNodes(r.Context(), rs.ID)
	}
	s.audit(r.Context(), admin.Username, "route_set.apply_template", rs.Name, map[string]any{
		"route_set_id": rs.ID,
		"template":     tplName,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, toRouteSetDTO(rs, gotRules))
}

// ---------- GeoData API 与公开下载 ----------
