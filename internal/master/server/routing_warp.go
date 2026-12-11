package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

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
	affectedIDs, err := s.store.ListNodeIDsAffectedByOutbound(r.Context(), ob.ID)
	if err != nil {
		s.log.Error("list affected nodes for outbound failed", "outbound_id", ob.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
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
