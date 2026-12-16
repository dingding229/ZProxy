package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) registerRoutingRoutes(mux *http.ServeMux) {
	// 出站
	mux.HandleFunc("GET /api/outbounds", s.handleListOutbounds)
	mux.HandleFunc("POST /api/outbounds", s.handleCreateOutbound)
	mux.HandleFunc("GET /api/outbounds/{id}", s.handleGetOutbound)
	mux.HandleFunc("PUT /api/outbounds/{id}", s.handleUpdateOutbound)
	mux.HandleFunc("DELETE /api/outbounds/{id}", s.handleDeleteOutbound)
	mux.HandleFunc("GET /api/outbounds/{id}/nodes", s.handleListOutboundNodes)
	mux.HandleFunc("POST /api/outbounds/{id}/test", s.handleTestOutbound)
	mux.HandleFunc("POST /api/outbounds/warp/register", s.handleWarpRegister)
	mux.HandleFunc("POST /api/outbounds/warp/import", s.handleWarpImport)

	// 路由方案
	mux.HandleFunc("GET /api/route-sets", s.handleListRouteSets)
	mux.HandleFunc("POST /api/route-sets", s.handleCreateRouteSet)
	mux.HandleFunc("GET /api/route-sets/{id}", s.handleGetRouteSet)
	mux.HandleFunc("PUT /api/route-sets/{id}", s.handleUpdateRouteSet)
	mux.HandleFunc("DELETE /api/route-sets/{id}", s.handleDeleteRouteSet)
	mux.HandleFunc("POST /api/route-sets/{id}/templates/{name}", s.handleApplyRouteTemplate)

	// GeoData 管理与公开下载
	mux.HandleFunc("GET /api/geodata", s.handleGetGeoData)
	mux.HandleFunc("PUT /api/geodata/settings", s.handlePutGeoDataSettings)
	mux.HandleFunc("POST /api/geodata/update", s.handleUpdateGeoData)
	mux.HandleFunc("GET /api/geodata/categories", s.handleGeoDataCategories)
	mux.HandleFunc("GET /dl/geodata/{filename}", s.handleDownloadGeoData)
}

// ---------- 出站 DTO 与校验 ----------

type outboundEgressDeliveryDTO struct {
	Status string `json:"status"` // "applied" | "degraded" | "stripped"
	Detail string `json:"detail,omitempty"`
}

type outboundDTO struct {
	ID              int64                      `json:"id"`
	Tag             string                     `json:"tag"`
	Name            string                     `json:"name"`
	Type            string                     `json:"type"`
	NodeID          *int64                     `json:"node_id"`
	TargetInboundID *int64                     `json:"target_inbound_id,omitempty"`
	ViaUserID       *int64                     `json:"via_user_id,omitempty"`
	Settings        json.RawMessage            `json:"settings"`
	NeedsReentry    bool                       `json:"needs_reentry"`
	EgressDelivery  *outboundEgressDeliveryDTO `json:"egress_delivery,omitempty"`
	CreatedAt       int64                      `json:"created_at"`
	UpdatedAt       int64                      `json:"updated_at"`
}

func toOutboundDTO(o store.Outbound) outboundDTO {
	return toOutboundDTOWithNode(o, nil)
}

func toOutboundDTOWithNode(o store.Outbound, node *store.Node) outboundDTO {
	return outboundDTO{
		ID:              o.ID,
		Tag:             o.Tag(),
		Name:            o.Name,
		Type:            o.Type,
		NodeID:          o.NodeID,
		TargetInboundID: o.TargetInboundID,
		ViaUserID:       o.ViaUserID,
		Settings:        routing.MaskOutboundSettings(o.Type, o.SettingsJSON),
		NeedsReentry:    o.NeedsReentry,
		EgressDelivery:  computeOutboundEgressDelivery(o, node),
		CreatedAt:       o.CreatedAt,
		UpdatedAt:       o.UpdatedAt,
	}
}

// computeOutboundEgressDelivery 计算出站源地址在目标节点上的实际下发状态（B02）。
func computeOutboundEgressDelivery(o store.Outbound, node *store.Node) *outboundEgressDeliveryDTO {
	if o.NodeID == nil || *o.NodeID <= 0 || node == nil {
		return nil
	}
	var hasV4, hasV6 bool
	switch o.Type {
	case wire.OutboundTypeDirect:
		var cfg wire.DirectOutboundSettings
		if err := json.Unmarshal([]byte(o.SettingsJSON), &cfg); err != nil {
			return nil
		}
		if s := strings.TrimSpace(cfg.SendThrough); s != "" {
			if a, err := netip.ParseAddr(s); err == nil && a.IsValid() {
				if a.Unmap().Is4() {
					hasV4 = true
				} else {
					hasV6 = true
				}
			}
		}
		if strings.TrimSpace(cfg.SendThroughV4) != "" {
			hasV4 = true
		}
		if strings.TrimSpace(cfg.SendThroughV6) != "" {
			hasV6 = true
		}
	case wire.OutboundTypeSocks5:
		var cfg wire.Socks5OutboundSettings
		if err := json.Unmarshal([]byte(o.SettingsJSON), &cfg); err != nil {
			return nil
		}
		hasV4 = strings.TrimSpace(cfg.SendThroughV4) != ""
		hasV6 = strings.TrimSpace(cfg.SendThroughV6) != ""
	case wire.OutboundTypeHTTP:
		var cfg wire.HTTPOutboundSettings
		if err := json.Unmarshal([]byte(o.SettingsJSON), &cfg); err != nil {
			return nil
		}
		hasV4 = strings.TrimSpace(cfg.SendThroughV4) != ""
		hasV6 = strings.TrimSpace(cfg.SendThroughV6) != ""
	default:
		return nil
	}
	if !hasV4 && !hasV6 {
		return nil
	}
	if store.NodeHasCapability(node.CapabilitiesJSON, wire.CapOutboundSendThroughDual) {
		return &outboundEgressDeliveryDTO{Status: "applied"}
	}
	if o.Type == wire.OutboundTypeSocks5 || o.Type == wire.OutboundTypeHTTP {
		return &outboundEgressDeliveryDTO{
			Status: "stripped",
			Detail: "该服务器 Agent 需升级至 1.0.2+ 才生效，当前下发已忽略出口源地址（使用系统默认）",
		}
	}
	if hasV4 && hasV6 {
		return &outboundEgressDeliveryDTO{
			Status: "degraded",
			Detail: "该服务器 Agent 需升级至 1.0.2+，当前仅下发 IPv4 源地址，IPv6 出口未生效",
		}
	}
	return &outboundEgressDeliveryDTO{
		Status: "applied",
		Detail: "旧版 Agent 兼容单出口源地址下发",
	}
}

func validateSendThroughV4V6(v4, v6 string) error {
	if s := strings.TrimSpace(v4); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsValid() || a.Zone() != "" || !a.Is4() {
			return fmt.Errorf("invalid send_through_v4 IP %q: must be a valid IPv4 address", v4)
		}
	}
	if s := strings.TrimSpace(v6); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsValid() || a.Zone() != "" || !a.Is6() || a.Is4In6() {
			return fmt.Errorf("invalid send_through_v6 IP %q: must be a valid IPv6 address", v6)
		}
	}
	return nil
}

func validateOutboundPayload(ctx context.Context, st *store.Store, typ string, nodeID, targetInbID, viaUserID *int64, raw json.RawMessage) error {
	switch typ {
	case wire.OutboundTypeDirect:
		if len(raw) > 0 {
			var cfg wire.DirectOutboundSettings
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return fmt.Errorf("invalid direct settings: %w", err)
			}
			if cfg.SendThrough != "" {
				a, err := netip.ParseAddr(strings.TrimSpace(cfg.SendThrough))
				if err != nil || !a.IsValid() || a.Zone() != "" {
					return fmt.Errorf("invalid send_through IP %q", cfg.SendThrough)
				}
			}
			if err := validateSendThroughV4V6(cfg.SendThroughV4, cfg.SendThroughV6); err != nil {
				return err
			}
			if _, err := routing.NormalizeDomainStrategy(cfg.DomainStrategy); err != nil {
				return err
			}
		}
		return nil

	case wire.OutboundTypeSocks5:
		var cfg wire.Socks5OutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("invalid socks5 settings: %w", err)
		}
		if strings.TrimSpace(cfg.Server) == "" || cfg.Port < 1 || cfg.Port > 65535 {
			return errors.New("socks5 server and valid port are required")
		}
		if err := validateSendThroughV4V6(cfg.SendThroughV4, cfg.SendThroughV6); err != nil {
			return err
		}
		return nil

	case wire.OutboundTypeHTTP:
		var cfg wire.HTTPOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("invalid http settings: %w", err)
		}
		if strings.TrimSpace(cfg.Server) == "" || cfg.Port < 1 || cfg.Port > 65535 {
			return errors.New("http server and valid port are required")
		}
		if err := validateSendThroughV4V6(cfg.SendThroughV4, cfg.SendThroughV6); err != nil {
			return err
		}
		return nil

	case wire.OutboundTypeNode:
		if targetInbID == nil || *targetInbID <= 0 {
			return errors.New("target_inbound_id is required for node outbound")
		}
		if viaUserID == nil || *viaUserID <= 0 {
			return errors.New("via_user_id is required for node outbound")
		}
		inb, err := st.GetInbound(ctx, *targetInbID)
		if err != nil {
			return fmt.Errorf("target inbound %d not found", *targetInbID)
		}
		if nodeID != nil && *nodeID == inb.NodeID {
			return configbuild.ErrOutboundLoop
		}
		if _, err := st.GetUser(ctx, *viaUserID); err != nil {
			return fmt.Errorf("via user %d not found", *viaUserID)
		}
		return nil

	case wire.OutboundTypeWireGuard:
		if nodeID == nil || *nodeID <= 0 {
			// 每节点自动注册 WARP 模式：允许 node_id 为空，无需手填私钥
			if len(raw) > 0 && string(raw) != "{}" && string(raw) != "null" {
				var autoCfg struct {
					Mode           string `json:"mode"`
					MTU            int    `json:"mtu"`
					DomainStrategy string `json:"domain_strategy"`
				}
				if err := json.Unmarshal(raw, &autoCfg); err != nil {
					return fmt.Errorf("invalid auto warp settings: %w", err)
				}
				if _, err := routing.NormalizeDomainStrategy(autoCfg.DomainStrategy); err != nil {
					return err
				}
			}
			return nil
		}
		var cfg wire.WireGuardOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("invalid wireguard settings: %w", err)
		}
		if err := validateWGSettings(cfg); err != nil {
			return err
		}
		if _, err := routing.NormalizeDomainStrategy(cfg.DomainStrategy); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("unsupported outbound type %q", typ)
	}
}

func validateWGSettings(cfg wire.WireGuardOutboundSettings) error {
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.SecretKey)); err != nil || len(raw) != 32 {
		return errors.New("wireguard secret_key must be 32-byte standard base64")
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.PeerPublicKey)); err != nil || len(raw) != 32 {
		return errors.New("wireguard peer_public_key must be 32-byte standard base64")
	}
	if strings.TrimSpace(cfg.PreSharedKey) != "" {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.PreSharedKey)); err != nil || len(raw) != 32 {
			return errors.New("wireguard pre_shared_key must be 32-byte standard base64")
		}
	}
	if len(cfg.Address) == 0 {
		return errors.New("wireguard address is required")
	}
	for _, a := range cfg.Address {
		if _, err := netip.ParsePrefix(strings.TrimSpace(a)); err != nil {
			if _, aerr := netip.ParseAddr(strings.TrimSpace(a)); aerr != nil {
				return fmt.Errorf("invalid wireguard address %q", a)
			}
		}
	}
	h, pStr, err := net.SplitHostPort(strings.TrimSpace(cfg.Endpoint))
	if err != nil || h == "" {
		return fmt.Errorf("invalid wireguard endpoint %q", cfg.Endpoint)
	}
	if p, perr := strconv.Atoi(pStr); perr != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid wireguard endpoint port %q", pStr)
	}
	if len(cfg.Reserved) != 0 && len(cfg.Reserved) != 3 {
		return errors.New("wireguard reserved must have 0 or 3 integers (0-255)")
	}
	for _, v := range cfg.Reserved {
		if v < 0 || v > 255 {
			return errors.New("wireguard reserved values must be 0-255")
		}
	}
	return nil
}

func normalizeOutboundSettingsForStorage(typ string, raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	switch typ {
	case wire.OutboundTypeDirect:
		var cfg wire.DirectOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil || cfg.DomainStrategy == "" {
			return raw
		}
		norm, err := routing.NormalizeDomainStrategy(cfg.DomainStrategy)
		if err != nil || norm == cfg.DomainStrategy {
			return raw
		}
		cfg.DomainStrategy = norm
		if b, err := json.Marshal(cfg); err == nil {
			return b
		}
		return raw
	case wire.OutboundTypeWireGuard:
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return raw
		}
		if ds, ok := m["domain_strategy"].(string); ok && ds != "" {
			if norm, err := routing.NormalizeDomainStrategy(ds); err == nil && norm != ds {
				if norm == "" {
					delete(m, "domain_strategy")
				} else {
					m["domain_strategy"] = norm
				}
				if b, err := json.Marshal(m); err == nil {
					return b
				}
			}
		}
		return raw
	default:
		return raw
	}
}

// ---------- 出站 HTTP Handlers ----------

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListOutbounds(r.Context())
	if err != nil {
		s.serverError(w, r, "handleListOutbounds", err)
		return
	}
	nodeMap := make(map[int64]*store.Node)
	if nodes, nerr := s.store.ListNodes(r.Context()); nerr == nil {
		for i := range nodes {
			n := nodes[i]
			nodeMap[n.ID] = &n
		}
	}
	out := make([]outboundDTO, 0, len(list))
	for _, o := range list {
		var node *store.Node
		if o.NodeID != nil {
			node = nodeMap[*o.NodeID]
		}
		out = append(out, toOutboundDTOWithNode(o, node))
	}
	writeJSON(w, http.StatusOK, map[string]any{"outbounds": out})
}

func (s *Server) handleGetOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	o, err := s.store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		s.serverError(w, r, "handleGetOutbound", err)
		return
	}
	var node *store.Node
	if o.NodeID != nil && *o.NodeID > 0 {
		if n, nerr := s.store.GetNode(r.Context(), *o.NodeID); nerr == nil {
			node = &n
		}
	}
	writeJSON(w, http.StatusOK, toOutboundDTOWithNode(o, node))
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name            string          `json:"name"`
		Type            string          `json:"type"`
		NodeID          *int64          `json:"node_id"`
		TargetInboundID *int64          `json:"target_inbound_id"`
		ViaUserID       *int64          `json:"via_user_id"`
		Settings        json.RawMessage `json:"settings"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.TrimSpace(req.Type)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if len(req.Settings) == 0 {
		req.Settings = json.RawMessage("{}")
	}
	// FA-B-M16：归一化 node_id=0 为 nil，拒绝负数，并校验指定节点存在避免外键 500。
	if req.NodeID != nil {
		if *req.NodeID < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "node_id must be >= 0")
			return
		}
		if *req.NodeID == 0 {
			req.NodeID = nil
		} else {
			if _, gerr := s.store.GetNode(r.Context(), *req.NodeID); gerr != nil {
				if errors.Is(gerr, store.ErrNotFound) {
					writeError(w, http.StatusBadRequest, "bad_request", "node not found")
					return
				}
				s.serverError(w, r, "handleCreateOutbound", gerr, "node_id", *req.NodeID)
				return
			}
		}
	}
	if err := validateOutboundPayload(r.Context(), s.store, req.Type, req.NodeID, req.TargetInboundID, req.ViaUserID, req.Settings); err != nil {
		if errors.Is(err, configbuild.ErrOutboundLoop) {
			writeError(w, http.StatusBadRequest, "outbound_loop", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	req.Settings = normalizeOutboundSettingsForStorage(req.Type, req.Settings)
	encSettings, err := s.routingCrypto.EncryptOutboundSettings(req.Type, req.Settings)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to encrypt settings", "handleCreateOutbound", err)
		return
	}

	created, err := s.store.CreateOutbound(r.Context(), store.Outbound{
		Name:            req.Name,
		Type:            req.Type,
		NodeID:          req.NodeID,
		TargetInboundID: req.TargetInboundID,
		ViaUserID:       req.ViaUserID,
		SettingsJSON:    encSettings,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "outbound name already exists")
			return
		}
		s.serverError(w, r, "handleCreateOutbound", err)
		return
	}

	s.audit(r.Context(), admin.Username, "outbound.create", created.Name, map[string]any{
		"outbound_id": created.ID,
		"type":        created.Type,
		"node_id":     created.NodeID,
	}, clientIPString(r))
	var boundNode *store.Node
	if created.NodeID != nil && *created.NodeID > 0 {
		if n, nerr := s.store.GetNode(r.Context(), *created.NodeID); nerr == nil {
			boundNode = &n
		}
	}
	writeJSON(w, http.StatusCreated, toOutboundDTOWithNode(created, boundNode))
}

func (s *Server) handleUpdateOutbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	existing, err := s.store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		s.serverError(w, r, "handleUpdateOutbound", err)
		return
	}

	var req struct {
		Name            *string          `json:"name"`
		NodeID          *int64           `json:"node_id"`
		TargetInboundID *int64           `json:"target_inbound_id"`
		ViaUserID       *int64           `json:"via_user_id"`
		Settings        *json.RawMessage `json:"settings"`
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
	if req.NodeID != nil {
		if *req.NodeID < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "node_id must be >= 0")
			return
		}
		if *req.NodeID == 0 {
			next.NodeID = nil
		} else {
			if _, gerr := s.store.GetNode(r.Context(), *req.NodeID); gerr != nil {
				if errors.Is(gerr, store.ErrNotFound) {
					writeError(w, http.StatusBadRequest, "bad_request", "node not found")
					return
				}
				s.serverError(w, r, "handleUpdateOutbound", gerr, "node_id", *req.NodeID)
				return
			}
			v := *req.NodeID
			next.NodeID = &v
		}
	}
	if req.TargetInboundID != nil {
		v := *req.TargetInboundID
		next.TargetInboundID = &v
	}
	if req.ViaUserID != nil {
		v := *req.ViaUserID
		next.ViaUserID = &v
	}

	if req.Settings != nil {
		// 保留未填写的敏感字段（如密码/私钥为空时继承旧加密值）
		mergedRaw, err := s.mergePreservedSecrets(next.Type, existing.SettingsJSON, *req.Settings)
		if err != nil {
			if errors.Is(err, routing.ErrNeedsReentry) {
				writeError(w, http.StatusBadRequest, "needs_reentry", "密钥已变更导致原凭据无法解密，请重新填写密码或密钥")
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if err := validateOutboundPayload(r.Context(), s.store, next.Type, next.NodeID, next.TargetInboundID, next.ViaUserID, mergedRaw); err != nil {
			if errors.Is(err, configbuild.ErrOutboundLoop) {
				writeError(w, http.StatusBadRequest, "outbound_loop", err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		mergedRaw = normalizeOutboundSettingsForStorage(next.Type, mergedRaw)
		enc, err := s.routingCrypto.EncryptOutboundSettings(next.Type, mergedRaw)
		if err != nil {
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to encrypt settings", "handleUpdateOutbound", err)
			return
		}
		next.SettingsJSON = enc
		next.NeedsReentry = false
	} else if next.Type == wire.OutboundTypeNode {
		if err := validateOutboundPayload(r.Context(), s.store, next.Type, next.NodeID, next.TargetInboundID, next.ViaUserID, nil); err != nil {
			if errors.Is(err, configbuild.ErrOutboundLoop) {
				writeError(w, http.StatusBadRequest, "outbound_loop", err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	} else if req.NodeID != nil && next.Type == wire.OutboundTypeWireGuard {
		// 修改 node_id 时重新校验 WireGuard 出站约束（如必须绑定有效节点）
		var rawSettings json.RawMessage
		if dec, derr := s.routingCrypto.DecryptOutboundSettings(next.Type, existing.SettingsJSON); derr == nil {
			rawSettings = dec
		}
		if err := validateOutboundPayload(r.Context(), s.store, next.Type, next.NodeID, next.TargetInboundID, next.ViaUserID, rawSettings); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}

	updated, err := s.store.UpdateOutbound(r.Context(), next)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "outbound name already exists")
			return
		}
		s.serverError(w, r, "handleUpdateOutbound", err)
		return
	}

	// 递增引用该出站的全部节点 revision
	if nids, err := s.store.ListNodeIDsAffectedByOutbound(r.Context(), updated.ID); err == nil && len(nids) > 0 {
		s.applyChange(r.Context(), nids...)
	}

	s.audit(r.Context(), admin.Username, "outbound.update", updated.Name, map[string]any{
		"outbound_id": updated.ID,
		"type":        updated.Type,
	}, clientIPString(r))
	var boundNode *store.Node
	if updated.NodeID != nil && *updated.NodeID > 0 {
		if n, nerr := s.store.GetNode(r.Context(), *updated.NodeID); nerr == nil {
			boundNode = &n
		}
	}
	writeJSON(w, http.StatusOK, toOutboundDTOWithNode(updated, boundNode))
}

func (s *Server) mergePreservedSecrets(typ, oldStored string, incoming json.RawMessage) (json.RawMessage, error) {
	oldDec, decErr := s.routingCrypto.DecryptOutboundSettings(typ, oldStored)
	var incomingKeys map[string]json.RawMessage
	_ = json.Unmarshal(incoming, &incomingKeys)
	switch typ {
	case wire.OutboundTypeSocks5:
		var oldCfg, newCfg wire.Socks5OutboundSettings
		if decErr == nil {
			_ = json.Unmarshal(oldDec, &oldCfg)
		}
		if err := json.Unmarshal(incoming, &newCfg); err != nil {
			return nil, err
		}
		if decErr == nil {
			if _, ok := incomingKeys["udp"]; !ok {
				newCfg.UDP = oldCfg.UDP
			}
		}
		if newCfg.Password == "" {
			if decErr != nil {
				if strings.TrimSpace(newCfg.Username) != "" {
					return nil, routing.ErrNeedsReentry
				}
			} else {
				newCfg.Password = oldCfg.Password
			}
		}
		return json.Marshal(newCfg)
	case wire.OutboundTypeHTTP:
		var oldCfg, newCfg wire.HTTPOutboundSettings
		if decErr == nil {
			_ = json.Unmarshal(oldDec, &oldCfg)
		}
		if err := json.Unmarshal(incoming, &newCfg); err != nil {
			return nil, err
		}
		if decErr == nil {
			if _, ok := incomingKeys["tls"]; !ok {
				newCfg.TLS = oldCfg.TLS
			}
			if _, ok := incomingKeys["server_name"]; !ok {
				newCfg.ServerName = oldCfg.ServerName
			}
		}
		if newCfg.Password == "" {
			if decErr != nil {
				if strings.TrimSpace(newCfg.Username) != "" {
					return nil, routing.ErrNeedsReentry
				}
			} else {
				newCfg.Password = oldCfg.Password
			}
		}
		return json.Marshal(newCfg)
	case wire.OutboundTypeWireGuard:
		var oldCfg, newCfg wire.WireGuardOutboundSettings
		if decErr == nil {
			_ = json.Unmarshal(oldDec, &oldCfg)
		}
		if err := json.Unmarshal(incoming, &newCfg); err != nil {
			return nil, err
		}
		if newCfg.SecretKey == "" {
			if decErr != nil {
				return nil, routing.ErrNeedsReentry
			}
			newCfg.SecretKey = oldCfg.SecretKey
		}
		// PreSharedKey 为可选项（WARP/多数 WG 无 PSK）；解密失败时允许留空按空保存。
		if newCfg.PreSharedKey == "" && decErr == nil {
			newCfg.PreSharedKey = oldCfg.PreSharedKey
		}
		return json.Marshal(newCfg)
	default:
		return incoming, nil
	}
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	existing, err := s.store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		s.serverError(w, r, "handleDeleteOutbound", err)
		return
	}

	if err := s.store.DeleteOutbound(r.Context(), id); err != nil {
		var inUse *store.OutboundInUseError
		if errors.As(err, &inUse) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":    "outbound_in_use",
					"message": "outbound is referenced by route rules",
				},
				"references": inUse.References,
			})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		s.serverError(w, r, "handleDeleteOutbound", err)
		return
	}
	s.audit(r.Context(), admin.Username, "outbound.delete", existing.Name, map[string]any{
		"outbound_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
