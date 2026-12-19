package routing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

func (s *HTTP) handleTestOutbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	ob, err := s.Store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		s.ServerError(w, r, "handleTestOutbound", err)
		return
	}

	var req struct {
		NodeID     int64  `json:"node_id"`
		URL        string `json:"url"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.URL) != "" {
		if len(req.URL) > 2048 {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "url must not exceed 2048 bytes")
			return
		}
		validURL, err := s.ValidateHTTPURL(req.URL)
		if err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "url: "+err.Error())
			return
		}
		req.URL = validURL
	}
	if req.NodeID <= 0 {
		if ob.NodeID != nil && *ob.NodeID > 0 {
			req.NodeID = *ob.NodeID
		} else {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "node_id is required")
			return
		}
	}
	node, err := s.Store.Reader.RoutingNode(r.Context(), req.NodeID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.ServerError(w, r, "handleTestOutbound", err)
		return
	}
	if !s.Hub.Online(node.ID) {
		s.WriteError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}

	tctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	env, err := s.Hub.Request(tctx, node.ID, wire.TypeOutboundTest, wire.OutboundTest{
		Tag:        ob.Tag(),
		URL:        req.URL,
		TimeoutSec: req.TimeoutSec,
	})
	if err != nil {
		if errors.Is(err, s.ErrNodeOffline) {
			s.WriteError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			s.WriteError(w, http.StatusGatewayTimeout, "timeout", "outbound test timed out")
			return
		}
		s.ServerErrorWithCode(w, r, http.StatusBadGateway, "outbound_test_failed", err.Error(), "handleTestOutbound", err)
		return
	}
	resp, err := wire.DecodeData[wire.OutboundTestResp](env)
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusBadGateway, "bad_agent_response", "invalid agent response", "handleTestOutbound", err)
		return
	}
	s.Audit(r.Context(), admin, "outbound.test", ob.Name, map[string]any{
		"outbound_id": ob.ID,
		"node_id":     node.ID,
		"ok":          resp.OK,
		"exit_ip":     resp.ExitIP,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, resp)
}

// ---------- WARP 注册与导入 ----------

func (s *HTTP) handleWarpRegister(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		NodeID         *int64 `json:"node_id"`
		Name           string `json:"name"`
		MTU            int    `json:"mtu,omitempty"`
		DomainStrategy string `json:"domain_strategy,omitempty"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}

	// 模式 A：node_id 为空 → 「每节点自动注册」全局 WARP 出站
	if req.NodeID == nil || *req.NodeID <= 0 {
		autoSettings, _ := json.Marshal(map[string]any{
			"mode":            "warp_auto",
			"mtu":             req.MTU,
			"domain_strategy": req.DomainStrategy,
		})
		created, err := s.Store.CreateOutbound(r.Context(), Outbound{
			Name:         req.Name,
			Type:         wire.OutboundTypeWireGuard,
			NodeID:       nil,
			SettingsJSON: string(autoSettings),
		})
		if err != nil {
			if errors.Is(err, db.ErrConflict) {
				s.WriteError(w, http.StatusConflict, "conflict", "outbound name already exists")
				return
			}
			s.ServerError(w, r, "handleWarpRegister", err)
			return
		}
		s.Audit(r.Context(), admin, "outbound.warp_auto_create", created.Name, map[string]any{
			"outbound_id": created.ID,
			"mode":        "warp_auto",
		}, s.ClientIP(r))
		s.WriteJSON(w, http.StatusCreated, toOutboundDTO(created))
		return
	}

	// 模式 B：绑定单个节点 → 立即为该节点注册一个 WARP 账户
	nid := *req.NodeID
	if _, err := s.Store.Reader.RoutingNode(r.Context(), nid); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.ServerError(w, r, "handleWarpRegister", err)
		return
	}

	apiVer, _ := s.Store.GetSetting(r.Context(), SettingWarpAPIVersion)
	reg, err := s.WarpClient.RegisterWarp(r.Context(), apiVer)
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusBadGateway, "warp_register_failed", err.Error(), "handleWarpRegister", err, "node_id", nid)
		return
	}
	if req.MTU > 0 {
		reg.Settings.MTU = req.MTU
	}
	if req.DomainStrategy != "" {
		reg.Settings.DomainStrategy = req.DomainStrategy
	}

	rawSettings, _ := json.Marshal(reg.Settings)
	encSettings, err := s.RoutingCrypto.EncryptOutboundSettings(wire.OutboundTypeWireGuard, rawSettings)
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to encrypt warp key", "handleWarpRegister", err)
		return
	}
	tokenEnc, err := s.RoutingCrypto.EncryptString(reg.Token)
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to encrypt warp token", "handleWarpRegister", err)
		return
	}

	created, err := s.Store.CreateOutboundWithWarpAccount(r.Context(), Outbound{
		Name:         req.Name,
		Type:         wire.OutboundTypeWireGuard,
		NodeID:       &nid,
		SettingsJSON: encSettings,
	}, WarpAccount{
		NodeID:      nid,
		Status:      WarpStatusReady,
		DeviceID:    reg.DeviceID,
		TokenEnc:    tokenEnc,
		License:     reg.License,
		SettingsEnc: encSettings,
	})
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "outbound name already exists")
			return
		}
		s.ServerError(w, r, "handleWarpRegister", err)
		return
	}

	s.Audit(r.Context(), admin, "outbound.warp_register", created.Name, map[string]any{
		"outbound_id": created.ID,
		"node_id":     nid,
		"device_id":   reg.DeviceID,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusCreated, toOutboundDTO(created))
}

func (s *HTTP) handleWarpImport(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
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
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.NodeID <= 0 || req.Name == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "node_id and name are required")
		return
	}
	if _, err := s.Store.Reader.RoutingNode(r.Context(), req.NodeID); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.ServerError(w, r, "handleWarpImport", err)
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
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rawSettings, _ := json.Marshal(wgCfg)
	encSettings, err := s.RoutingCrypto.EncryptOutboundSettings(wire.OutboundTypeWireGuard, rawSettings)
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to encrypt settings", "handleWarpImport", err)
		return
	}
	nid := req.NodeID
	created, err := s.Store.CreateOutbound(r.Context(), Outbound{
		Name:         req.Name,
		Type:         wire.OutboundTypeWireGuard,
		NodeID:       &nid,
		SettingsJSON: encSettings,
	})
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "outbound name already exists")
			return
		}
		s.ServerError(w, r, "handleWarpImport", err)
		return
	}
	s.Audit(r.Context(), admin, "outbound.warp_import", created.Name, map[string]any{
		"outbound_id": created.ID,
		"node_id":     req.NodeID,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusCreated, toOutboundDTO(created))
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

func (s *HTTP) handleListOutboundNodes(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid outbound id")
		return
	}
	ob, err := s.Store.GetOutbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "outbound not found")
			return
		}
		s.ServerError(w, r, "handleListOutboundNodes", err)
		return
	}

	nodes, err := s.Store.Reader.RoutingNodes(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleListOutboundNodes", err)
		return
	}
	affectedIDs, err := s.Store.ListNodeIDsAffectedByOutbound(r.Context(), ob.ID)
	if err != nil {
		s.ServerError(w, r, "handleListOutboundNodes", err, "outbound_id", ob.ID)
		return
	}
	affectedSet := make(map[int64]bool, len(affectedIDs))
	for _, nid := range affectedIDs {
		affectedSet[nid] = true
	}

	warpByNode := make(map[int64]WarpAccount)
	if ob.Type == wire.OutboundTypeWireGuard {
		if accs, err := s.Store.ListWarpAccountsByOutbound(r.Context(), ob.ID); err == nil {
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
		if st, ok := s.Status(n.ID); ok && st.Online {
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
			item.Available = item.WarpStatus == WarpStatusReady
		} else {
			item.Available = !ob.NeedsReentry
		}
		out = append(out, item)
	}

	s.WriteJSON(w, http.StatusOK, map[string]any{
		"outbound_id": ob.ID,
		"tag":         tag,
		"type":        ob.Type,
		"node_id":     ob.NodeID,
		"nodes":       out,
	})
}
