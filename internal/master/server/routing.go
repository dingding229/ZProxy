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
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/core/router"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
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

type outboundDTO struct {
	ID              int64           `json:"id"`
	Tag             string          `json:"tag"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	NodeID          *int64          `json:"node_id"`
	TargetInboundID *int64          `json:"target_inbound_id,omitempty"`
	ViaUserID       *int64          `json:"via_user_id,omitempty"`
	Settings        json.RawMessage `json:"settings"`
	NeedsReentry    bool            `json:"needs_reentry"`
	CreatedAt       int64           `json:"created_at"`
	UpdatedAt       int64           `json:"updated_at"`
}

func toOutboundDTO(o store.Outbound) outboundDTO {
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
		CreatedAt:       o.CreatedAt,
		UpdatedAt:       o.UpdatedAt,
	}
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
				if _, err := netip.ParseAddr(strings.TrimSpace(cfg.SendThrough)); err != nil {
					return fmt.Errorf("invalid send_through IP %q", cfg.SendThrough)
				}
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
		return nil

	case wire.OutboundTypeHTTP:
		var cfg wire.HTTPOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("invalid http settings: %w", err)
		}
		if strings.TrimSpace(cfg.Server) == "" || cfg.Port < 1 || cfg.Port > 65535 {
			return errors.New("http server and valid port are required")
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

// ---------- 出站 HTTP Handlers ----------

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListOutbounds(r.Context())
	if err != nil {
		s.log.Error("list outbounds failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]outboundDTO, 0, len(list))
	for _, o := range list {
		out = append(out, toOutboundDTO(o))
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
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, toOutboundDTO(o))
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
	if err := validateOutboundPayload(r.Context(), s.store, req.Type, req.NodeID, req.TargetInboundID, req.ViaUserID, req.Settings); err != nil {
		if errors.Is(err, configbuild.ErrOutboundLoop) {
			writeError(w, http.StatusBadRequest, "outbound_loop", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	encSettings, err := s.routingCrypto.EncryptOutboundSettings(req.Type, req.Settings)
	if err != nil {
		s.log.Error("encrypt outbound settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encrypt settings")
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
		s.log.Error("create outbound failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.audit(r.Context(), admin.Username, "outbound.create", created.Name, map[string]any{
		"outbound_id": created.ID,
		"type":        created.Type,
		"node_id":     created.NodeID,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, toOutboundDTO(created))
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
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
		if *req.NodeID == 0 {
			next.NodeID = nil
		} else {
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
		enc, err := s.routingCrypto.EncryptOutboundSettings(next.Type, mergedRaw)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to encrypt settings")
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
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
	writeJSON(w, http.StatusOK, toOutboundDTO(updated))
}

func (s *Server) mergePreservedSecrets(typ, oldStored string, incoming json.RawMessage) (json.RawMessage, error) {
	oldDec, _ := s.routingCrypto.DecryptOutboundSettings(typ, oldStored)
	switch typ {
	case wire.OutboundTypeSocks5:
		var oldCfg, newCfg wire.Socks5OutboundSettings
		_ = json.Unmarshal(oldDec, &oldCfg)
		if err := json.Unmarshal(incoming, &newCfg); err != nil {
			return nil, err
		}
		if newCfg.Password == "" {
			newCfg.Password = oldCfg.Password
		}
		return json.Marshal(newCfg)
	case wire.OutboundTypeHTTP:
		var oldCfg, newCfg wire.HTTPOutboundSettings
		_ = json.Unmarshal(oldDec, &oldCfg)
		if err := json.Unmarshal(incoming, &newCfg); err != nil {
			return nil, err
		}
		if newCfg.Password == "" {
			newCfg.Password = oldCfg.Password
		}
		return json.Marshal(newCfg)
	case wire.OutboundTypeWireGuard:
		var oldCfg, newCfg wire.WireGuardOutboundSettings
		_ = json.Unmarshal(oldDec, &oldCfg)
		if err := json.Unmarshal(incoming, &newCfg); err != nil {
			return nil, err
		}
		if newCfg.SecretKey == "" {
			newCfg.SecretKey = oldCfg.SecretKey
		}
		if newCfg.PreSharedKey == "" {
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
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	refs, err := s.store.FindOutboundReferences(r.Context(), existing.Tag())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(refs) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{
				"code":    "outbound_in_use",
				"message": "outbound is referenced by route rules",
			},
			"references": refs,
		})
		return
	}

	if err := s.store.DeleteOutbound(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "outbound.delete", existing.Name, map[string]any{
		"outbound_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestOutbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	ob, err := s.store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		NodeID     int64  `json:"node_id"`
		URL        string `json:"url"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.URL) != "" {
		if len(req.URL) > 2048 {
			writeError(w, http.StatusBadRequest, "bad_request", "url must not exceed 2048 bytes")
			return
		}
		validURL, err := validateHTTPURL(req.URL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "url: "+err.Error())
			return
		}
		req.URL = validURL
	}
	if req.NodeID <= 0 {
		if ob.NodeID != nil && *ob.NodeID > 0 {
			req.NodeID = *ob.NodeID
		} else {
			writeError(w, http.StatusBadRequest, "bad_request", "node_id is required")
			return
		}
	}
	node, err := s.store.GetNode(r.Context(), req.NodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if !store.NodeHasCapability(node.CapabilitiesJSON, wire.CapRouting) {
		writeError(w, http.StatusConflict, "agent_upgrade_required", "agent does not support routing.v1")
		return
	}
	if !s.hub.Online(node.ID) {
		writeError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}

	tctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	env, err := s.hub.Request(tctx, node.ID, wire.TypeOutboundTest, wire.OutboundTest{
		Tag:        ob.Tag(),
		URL:        req.URL,
		TimeoutSec: req.TimeoutSec,
	})
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "timeout", "outbound test timed out")
			return
		}
		writeError(w, http.StatusBadGateway, "outbound_test_failed", err.Error())
		return
	}
	resp, err := wire.DecodeData[wire.OutboundTestResp](env)
	if err != nil {
		writeError(w, http.StatusBadGateway, "bad_agent_response", "invalid agent response")
		return
	}
	s.audit(r.Context(), admin.Username, "outbound.test", ob.Name, map[string]any{
		"outbound_id": ob.ID,
		"node_id":     node.ID,
		"ok":          resp.OK,
		"exit_ip":     resp.ExitIP,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, resp)
}

// ---------- WARP 注册与导入 ----------

func (s *Server) handleWarpRegister(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		NodeID         *int64 `json:"node_id"`
		Name           string `json:"name"`
		MTU            int    `json:"mtu,omitempty"`
		DomainStrategy string `json:"domain_strategy,omitempty"`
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

	// 模式 A：node_id 为空 → 「每节点自动注册」全局 WARP 出站
	if req.NodeID == nil || *req.NodeID <= 0 {
		autoSettings, _ := json.Marshal(map[string]any{
			"mode":            "warp_auto",
			"mtu":             req.MTU,
			"domain_strategy": req.DomainStrategy,
		})
		created, err := s.store.CreateOutbound(r.Context(), store.Outbound{
			Name:         req.Name,
			Type:         wire.OutboundTypeWireGuard,
			NodeID:       nil,
			SettingsJSON: string(autoSettings),
		})
		if err != nil {
			if errors.Is(err, store.ErrConflict) {
				writeError(w, http.StatusConflict, "conflict", "outbound name already exists")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		s.audit(r.Context(), admin.Username, "outbound.warp_auto_create", created.Name, map[string]any{
			"outbound_id": created.ID,
			"mode":        "warp_auto",
		}, clientIPString(r))
		writeJSON(w, http.StatusCreated, toOutboundDTO(created))
		return
	}

	// 模式 B：绑定单个节点 → 立即为该节点注册一个 WARP 账户
	nid := *req.NodeID
	if _, err := s.store.GetNode(r.Context(), nid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	apiVer, _ := s.store.GetSetting(r.Context(), routing.SettingWarpAPIVersion)
	reg, err := s.warpClient.RegisterWarp(r.Context(), apiVer)
	if err != nil {
		s.log.Warn("warp register failed", "node_id", nid, "err", err)
		writeError(w, http.StatusBadGateway, "warp_register_failed", err.Error())
		return
	}
	if req.MTU > 0 {
		reg.Settings.MTU = req.MTU
	}
	if req.DomainStrategy != "" {
		reg.Settings.DomainStrategy = req.DomainStrategy
	}

	rawSettings, _ := json.Marshal(reg.Settings)
	encSettings, err := s.routingCrypto.EncryptOutboundSettings(wire.OutboundTypeWireGuard, rawSettings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encrypt warp key")
		return
	}
	tokenEnc, err := s.routingCrypto.EncryptString(reg.Token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encrypt warp token")
		return
	}

	created, err := s.store.CreateOutbound(r.Context(), store.Outbound{
		Name:         req.Name,
		Type:         wire.OutboundTypeWireGuard,
		NodeID:       &nid,
		SettingsJSON: encSettings,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "outbound name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.UpsertWarpAccount(r.Context(), store.WarpAccount{
		OutboundID:  created.ID,
		NodeID:      nid,
		Status:      store.WarpStatusReady,
		DeviceID:    reg.DeviceID,
		TokenEnc:    tokenEnc,
		License:     reg.License,
		SettingsEnc: encSettings,
	}); err != nil {
		s.log.Warn("save warp_account failed", "outbound_id", created.ID, "node_id", nid, "err", err)
	}

	s.audit(r.Context(), admin.Username, "outbound.warp_register", created.Name, map[string]any{
		"outbound_id": created.ID,
		"node_id":     nid,
		"device_id":   reg.DeviceID,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, toOutboundDTO(created))
}

func (s *Server) handleWarpImport(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		NodeID         int64    `json:"node_id"`
		Name           string   `json:"name"`
		SecretKey      string   `json:"secret_key"`
		Address        []string `json:"address"`
		PeerPublicKey  string   `json:"peer_public_key"`
		PreSharedKey   string   `json:"pre_shared_key"`
		Endpoint       string   `json:"endpoint"`
		Reserved       []int    `json:"reserved"`
		MTU            int      `json:"mtu"`
		KeepAliveSec   int      `json:"keepalive_sec"`
		DomainStrategy string   `json:"domain_strategy"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.NodeID <= 0 || req.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "node_id and name are required")
		return
	}
	if _, err := s.store.GetNode(r.Context(), req.NodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	wgCfg := wire.WireGuardOutboundSettings{
		SecretKey:      req.SecretKey,
		Address:        req.Address,
		PeerPublicKey:  req.PeerPublicKey,
		PreSharedKey:   req.PreSharedKey,
		Endpoint:       req.Endpoint,
		Reserved:       req.Reserved,
		MTU:            req.MTU,
		KeepAliveSec:   req.KeepAliveSec,
		DomainStrategy: req.DomainStrategy,
	}
	if err := validateWGSettings(wgCfg); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rawSettings, _ := json.Marshal(wgCfg)
	encSettings, err := s.routingCrypto.EncryptOutboundSettings(wire.OutboundTypeWireGuard, rawSettings)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to encrypt settings")
		return
	}
	nid := req.NodeID
	created, err := s.store.CreateOutbound(r.Context(), store.Outbound{
		Name:         req.Name,
		Type:         wire.OutboundTypeWireGuard,
		NodeID:       &nid,
		SettingsJSON: encSettings,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "outbound name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "outbound.warp_import", created.Name, map[string]any{
		"outbound_id": created.ID,
		"node_id":     req.NodeID,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, toOutboundDTO(created))
}

// ---------- 路由方案与模板 ----------

type routeRuleDTO struct {
	ID         int64           `json:"id"`
	Position   int             `json:"position"`
	Enabled    bool            `json:"enabled"`
	Outbound   string          `json:"outbound"`
	Conditions json.RawMessage `json:"conditions"`
	Remark     string          `json:"remark"`
	HitCount   int64           `json:"hit_count"`
	LastHitAt  int64           `json:"last_hit_at"`
}

type routeSetWarningDTO struct {
	NodeID int64  `json:"node_id"`
	RuleID int64  `json:"rule_id"`
	Reason string `json:"reason"`
}

type routeSetDTO struct {
	ID              int64                `json:"id"`
	Name            string               `json:"name"`
	DefaultOutbound string               `json:"default_outbound"`
	DomainStrategy  string               `json:"domain_strategy"`
	Sniffing        wire.SniffingSpec    `json:"sniffing"`
	Rules           []routeRuleDTO       `json:"rules"`
	Warnings        []routeSetWarningDTO `json:"warnings,omitempty"`
	CreatedAt       int64                `json:"created_at"`
	UpdatedAt       int64                `json:"updated_at"`
}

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
	nids, err := s.store.ListNodeIDsByRouteSet(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(nids) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": map[string]any{
				"code":    "route_set_in_use",
				"message": "route set is in use by nodes",
			},
			"node_ids": nids,
		})
		return
	}

	if err := s.store.DeleteRouteSet(r.Context(), id); err != nil {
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
	s.audit(r.Context(), admin.Username, "route_set.apply_template", rs.Name, map[string]any{
		"route_set_id": rs.ID,
		"template":     tplName,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, toRouteSetDTO(rs, gotRules))
}

// ---------- GeoData API 与公开下载 ----------

func (s *Server) handleGetGeoData(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	recs, err := s.store.ListGeoData(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	siteSrc, _ := s.store.GetSetting(ctx, routing.SettingGeoSiteSource)
	ipSrc, _ := s.store.GetSetting(ctx, routing.SettingGeoIPSource)
	autoUpd, _ := s.store.GetSetting(ctx, routing.SettingGeoAutoUpdate)
	warpVer, _ := s.store.GetSetting(ctx, routing.SettingWarpAPIVersion)
	if siteSrc == "" {
		siteSrc = "v2fly"
	}
	if ipSrc == "" {
		ipSrc = "loyalsoldier"
	}
	if warpVer == "" {
		warpVer = routing.DefaultWarpAPIVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files": recs,
		"settings": map[string]any{
			"geosite_source":   siteSrc,
			"geoip_source":     ipSrc,
			"auto_update":      autoUpd == "true",
			"warp_api_version": warpVer,
		},
	})
}

func validateGeoSourceSetting(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len(v) > 1024 {
		return "", errors.New("geodata source length must not exceed 1024 characters")
	}
	if v == "" || v == "v2fly" || v == "loyalsoldier" {
		return v, nil
	}
	return validateHTTPURL(v)
}

func validateWarpAPIVersion(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len(v) > 64 {
		return "", errors.New("warp_api_version length must not exceed 64 characters")
	}
	for _, r := range v {
		if r == '/' || r == '\\' || r == '\'' || r == '"' || r <= 0x20 || r == 0x7f {
			return "", errors.New("warp_api_version contains invalid characters")
		}
	}
	return v, nil
}

func (s *Server) handlePutGeoDataSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		GeoSiteSource  *string `json:"geosite_source"`
		GeoIPSource    *string `json:"geoip_source"`
		AutoUpdate     *bool   `json:"auto_update"`
		WarpAPIVersion *string `json:"warp_api_version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	// 先做全部输入校验，再落库
	var siteVal, ipVal, warpVal *string
	if req.GeoSiteSource != nil {
		v, err := validateGeoSourceSetting(*req.GeoSiteSource)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "geosite_source: "+err.Error())
			return
		}
		siteVal = &v
	}
	if req.GeoIPSource != nil {
		v, err := validateGeoSourceSetting(*req.GeoIPSource)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "geoip_source: "+err.Error())
			return
		}
		ipVal = &v
	}
	if req.WarpAPIVersion != nil {
		v, err := validateWarpAPIVersion(*req.WarpAPIVersion)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		warpVal = &v
	}

	updates := map[string]string{}
	changed := map[string]any{}
	if siteVal != nil {
		updates[routing.SettingGeoSiteSource] = *siteVal
		changed["geosite_source"] = *siteVal
	}
	if ipVal != nil {
		updates[routing.SettingGeoIPSource] = *ipVal
		changed["geoip_source"] = *ipVal
	}
	if req.AutoUpdate != nil {
		updates[routing.SettingGeoAutoUpdate] = strconv.FormatBool(*req.AutoUpdate)
		changed["auto_update"] = *req.AutoUpdate
	}
	if warpVal != nil {
		updates[routing.SettingWarpAPIVersion] = *warpVal
		changed["warp_api_version"] = *warpVal
	}
	if len(updates) > 0 {
		if err := s.store.SetSettingsBatch(r.Context(), updates); err != nil {
			s.log.Error("save geodata settings failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	s.audit(r.Context(), admin.Username, "geodata.settings_update", "geodata", changed, clientIPString(r))
	s.handleGetGeoData(w, r)
}

func (s *Server) handleUpdateGeoData(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Kind string `json:"kind"` // "" 表示同时更新 geosite 和 geoip
	}
	_ = decodeJSON(r, &req)

	kinds := []string{routing.GeoKindGeoSite, routing.GeoKindGeoIP}
	if req.Kind != "" {
		if req.Kind != routing.GeoKindGeoSite && req.Kind != routing.GeoKindGeoIP {
			writeError(w, http.StatusBadRequest, "bad_request", "kind must be geosite or geoip")
			return
		}
		kinds = []string{req.Kind}
	}

	var updated []store.GeoDataRecord
	for _, k := range kinds {
		rec, err := s.geoSvc.Update(r.Context(), k)
		if err != nil {
			s.log.Warn("update geodata failed", "kind", k, "err", err)
			writeError(w, http.StatusBadGateway, "geodata_update_failed", fmt.Sprintf("%s: %v", k, err))
			return
		}
		updated = append(updated, rec)
	}
	// 递增所有带路由方案节点的 revision
	if nids, err := s.store.ListNodeIDsWithRouting(r.Context()); err == nil && len(nids) > 0 {
		s.applyChange(r.Context(), nids...)
	}
	s.audit(r.Context(), admin.Username, "geodata.update", "geodata", map[string]any{
		"kinds": kinds,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated})
}

func (s *Server) handleGeoDataCategories(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = routing.GeoKindGeoSite
	}
	if kind != routing.GeoKindGeoSite && kind != routing.GeoKindGeoIP {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be geosite or geoip")
		return
	}
	cats, err := s.geoSvc.Categories(r.Context(), kind)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":       kind,
		"categories": cats,
	})
}

// handleDownloadGeoData 提供公开的 /dl/geodata/<kind>-<sha256>.dat 下载（仅限数据库已登记的哈希）。
func (s *Server) handleDownloadGeoData(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("filename"))
	if !strings.HasSuffix(name, ".dat") {
		http.NotFound(w, r)
		return
	}
	base := strings.TrimSuffix(name, ".dat")
	kind, sha, ok := strings.Cut(base, "-")
	if !ok || (kind != routing.GeoKindGeoSite && kind != routing.GeoKindGeoIP) || len(sha) != 64 {
		http.NotFound(w, r)
		return
	}
	rec, err := s.store.GetGeoData(r.Context(), kind)
	if err != nil || !strings.EqualFold(rec.SHA256, sha) {
		http.NotFound(w, r)
		return
	}
	path := s.geoSvc.FilePath(kind, rec.SHA256)
	if _, err := os.Stat(path); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeFile(w, r, path)
}

type outboundNodeStatusDTO struct {
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	Online      bool   `json:"online"`
	Bound       bool   `json:"bound"`                 // 该节点的路由方案是否引用了此出站
	Available   bool   `json:"available"`             // 在该节点上是否可用（非跨节点绑定且 WARP 已就绪）
	WarpStatus  string `json:"warp_status,omitempty"` // pending | ready | failed
	WarpError   string `json:"warp_error,omitempty"`
	HealthOK    *bool  `json:"health_ok,omitempty"` // 心跳上报的可用性（nil 表示尚未探测）
	LatencyMs   int    `json:"latency_ms,omitempty"`
	HealthError string `json:"health_error,omitempty"`
	CheckedAt   int64  `json:"checked_at,omitempty"`
}

func (s *Server) handleListOutboundNodes(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	ob, err := s.store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	affectedIDs, _ := s.store.ListNodeIDsAffectedByOutbound(r.Context(), ob.ID)
	affectedSet := make(map[int64]bool, len(affectedIDs))
	for _, nid := range affectedIDs {
		affectedSet[nid] = true
	}

	warpByNode := make(map[int64]store.WarpAccount)
	if ob.Type == wire.OutboundTypeWireGuard {
		if accs, err := s.store.ListWarpAccountsByOutbound(r.Context(), ob.ID); err == nil {
			for _, a := range accs {
				warpByNode[a.NodeID] = a
			}
		}
	}

	tag := ob.Tag()
	out := make([]outboundNodeStatusDTO, 0, len(nodes))
	for _, n := range nodes {
		item := outboundNodeStatusDTO{
			NodeID:   n.ID,
			NodeName: n.Name,
			Bound:    affectedSet[n.ID],
		}
		if st, ok := s.hub.Status(n.ID); ok && st.Online {
			item.Online = true
			if st.Heartbeat != nil {
				for _, hs := range st.Heartbeat.Outbounds {
					if hs.Tag == tag {
						okVal := hs.OK
						item.HealthOK = &okVal
						item.LatencyMs = hs.LatencyMs
						item.HealthError = hs.Error
						item.CheckedAt = hs.CheckedAt
						break
					}
				}
			}
		}
		if wa, ok := warpByNode[n.ID]; ok {
			item.WarpStatus = wa.Status
			item.WarpError = wa.Error
		}
		// 判断该出站在本节点是否可用
		if ob.NodeID != nil {
			item.Available = (*ob.NodeID == n.ID) && !ob.NeedsReentry
		} else if ob.Type == wire.OutboundTypeWireGuard {
			item.Available = item.WarpStatus == store.WarpStatusReady
		} else {
			item.Available = !ob.NeedsReentry
		}
		out = append(out, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"outbound_id": ob.ID,
		"tag":         tag,
		"type":        ob.Type,
		"node_id":     ob.NodeID,
		"nodes":       out,
	})
}
