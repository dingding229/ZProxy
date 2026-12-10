package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/release"
	"zproxy/internal/wire"
)

type nodeWarpStatusDTO struct {
	OutboundID   int64  `json:"outbound_id"`
	OutboundTag  string `json:"outbound_tag"`
	OutboundName string `json:"outbound_name,omitempty"`
	Status       string `json:"status"` // pending | ready | failed
	Error        string `json:"error,omitempty"`
}

type nodeDTO struct {
	ID                     int64                   `json:"id"`
	Name                   string                  `json:"name"`
	Address                string                  `json:"address"`
	RelayAddress           string                  `json:"relay_address"`
	CountryCode            string                  `json:"country_code"`
	EffectiveCountryCode   string                  `json:"effective_country_code"`
	ReportedIPv4           string                  `json:"reported_ipv4"`
	ReportedIPv6           string                  `json:"reported_ipv6"`
	ReportedIPAt           int64                   `json:"reported_ip_at"`
	AgentRemoteIP          string                  `json:"agent_remote_ip"`
	Enabled                bool                    `json:"enabled"`
	Online                 bool                    `json:"online"`
	AgentVersion           string                  `json:"agent_version"`
	UpgradeAvailable       bool                    `json:"upgrade_available"`
	UpgradeState           string                  `json:"upgrade_state,omitempty"`
	SysInfo                json.RawMessage         `json:"sysinfo"`
	LastSeenAt             int64                   `json:"last_seen_at"`
	Revision               int64                   `json:"revision"`
	AppliedRev             int64                   `json:"applied_rev"`
	Sort                   int                     `json:"sort"`
	RouteSetID             *int64                  `json:"route_set_id"`
	Capabilities           []string                `json:"capabilities"`
	CreatedAt              int64                   `json:"created_at"`
	UpdatedAt              int64                   `json:"updated_at"`
	ForwardCount           int                     `json:"forward_count"`
	Status                 *wire.Heartbeat         `json:"status"`
	RelaysHosted           []forwardDTO            `json:"relays_hosted,omitempty"`
	RelaysInbound          []forwardDTO            `json:"relays_inbound,omitempty"`
	WarpStatuses           []nodeWarpStatusDTO     `json:"warp_statuses,omitempty"`
	Token                  string                  `json:"token,omitempty"`
	InstallCommand         string                  `json:"install_command,omitempty"`
	InstallCommandInsecure string                  `json:"install_command_insecure,omitempty"`
	UninstallCommand       string                  `json:"uninstall_command,omitempty"`
	MasterURLConfigured    *bool                   `json:"master_url_configured,omitempty"`
	QuotaBytes             int64                   `json:"quota_bytes"`
	QuotaResetDay          int                     `json:"quota_reset_day"`
	QuotaMode              string                  `json:"quota_mode"`
	QuotaCalibBytes        int64                   `json:"quota_calib_bytes"`
	QuotaAction            string                  `json:"quota_action"`
	QuotaExceeded          bool                    `json:"quota_exceeded"`
	QuotaExceededReason    string                  `json:"quota_exceeded_reason,omitempty"`
	RenewPrice             string                  `json:"renew_price"`
	RenewAt                int64                   `json:"renew_at"`
	Quota                  *store.NodeQuotaSummary `json:"quota,omitempty"`
}

func (s *Server) toNodeDTO(ctx context.Context, n store.Node) nodeDTO {
	var warpAccs []store.WarpAccount
	var outboundNames map[int64]string
	if s.store != nil {
		if accs, err := s.store.ListWarpAccountsByNode(ctx, n.ID); err == nil && len(accs) > 0 {
			warpAccs = accs
			if obs, err := s.store.ListOutbounds(ctx); err == nil && len(obs) > 0 {
				outboundNames = make(map[int64]string, len(obs))
				for _, ob := range obs {
					outboundNames[ob.ID] = ob.Name
				}
			}
		}
	}
	return s.toNodeDTOWithPreload(n, warpAccs, outboundNames)
}

func (s *Server) toNodeDTOWithPreload(n store.Node, warpAccs []store.WarpAccount, outboundNames map[int64]string) nodeDTO {
	sysInfo := json.RawMessage(n.SysInfoJSON)
	if len(sysInfo) == 0 || !json.Valid(sysInfo) {
		sysInfo = json.RawMessage("{}")
	}
	var online bool
	var status *wire.Heartbeat
	var remoteIP string
	if st, ok := s.hub.Status(n.ID); ok {
		remoteIP = st.RemoteIP
		if st.Online {
			online = true
			status = st.Heartbeat
		}
	}
	var caps []string
	if n.CapabilitiesJSON != "" {
		_ = json.Unmarshal([]byte(n.CapabilitiesJSON), &caps)
	}
	if caps == nil {
		caps = []string{}
	}
	var warpStatuses []nodeWarpStatusDTO
	if len(warpAccs) > 0 {
		warpStatuses = make([]nodeWarpStatusDTO, 0, len(warpAccs))
		for _, a := range warpAccs {
			ws := nodeWarpStatusDTO{
				OutboundID:   a.OutboundID,
				OutboundTag:  fmt.Sprintf("out-%d", a.OutboundID),
				OutboundName: outboundNames[a.OutboundID],
				Status:       a.Status,
				Error:        a.Error,
			}
			warpStatuses = append(warpStatuses, ws)
		}
	}
	return nodeDTO{
		ID:                   n.ID,
		Name:                 n.Name,
		Address:              n.Address,
		RelayAddress:         n.RelayAddress,
		CountryCode:          n.CountryCode,
		EffectiveCountryCode: nodeEffectiveCountryCode(s.ipgeo, n),
		ReportedIPv4:         n.ReportedIPv4,
		ReportedIPv6:         n.ReportedIPv6,
		ReportedIPAt:         n.ReportedIPAt,
		AgentRemoteIP:        remoteIP,
		Enabled:              n.Enabled,
		Online:               online,
		AgentVersion:         n.AgentVersion,
		SysInfo:              sysInfo,
		LastSeenAt:           n.LastSeenAt,
		Revision:             n.Revision,
		AppliedRev:           n.AppliedRev,
		Sort:                 n.Sort,
		RouteSetID:           n.RouteSetID,
		Capabilities:         caps,
		WarpStatuses:         warpStatuses,
		CreatedAt:            n.CreatedAt,
		UpdatedAt:            n.UpdatedAt,
		Status:               status,
		QuotaBytes:           n.QuotaBytes,
		QuotaResetDay:        n.QuotaResetDay,
		QuotaMode:            n.QuotaMode,
		QuotaCalibBytes:      n.QuotaCalibBytes,
		QuotaAction:          n.QuotaAction,
		QuotaExceeded:        n.QuotaExceeded,
		QuotaExceededReason:  store.QuotaExceededReason(n.QuotaExceeded, n.QuotaAction),
		RenewPrice:           n.RenewPrice,
		RenewAt:              n.RenewAt,
	}
}

func (s *Server) publicBaseURL(r *http.Request) string {
	if configured := s.configuredMasterPublicURL(r); configured != "" {
		return configured
	}
	scheme := "http"
	if s.auth.IsSecureRequest(r) {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = s.cfg.Listen
	}
	bp := s.cfg.BasePath
	if bp == "/" {
		bp = ""
	}
	return strings.TrimRight(scheme+"://"+host, "/") + bp
}

func (s *Server) masterURLConfigured(r *http.Request) bool {
	return s.configuredMasterPublicURL(r) != ""
}

func (s *Server) installCommand(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSL %s/dl/install-agent.sh | sh -s -- --token %s", base, token)
}

func (s *Server) installCommandInsecure(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSLk %s/dl/install-agent.sh | sh -s -- --token %s --insecure", base, token)
}

func (s *Server) uninstallCommand(r *http.Request) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSL %s/dl/install-agent.sh | sh -s -- uninstall --purge", base)
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.log.Error("list nodes failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	fwdCounts, _ := s.store.CountForwardsByAllNodes(ctx)
	upgrades, _ := s.store.ListLatestAgentUpgrades(ctx)
	warpByNode, _ := s.store.ListAllWarpAccounts(ctx)
	var outboundNames map[int64]string
	if len(warpByNode) > 0 {
		if obs, err := s.store.ListOutbounds(ctx); err == nil && len(obs) > 0 {
			outboundNames = make(map[int64]string, len(obs))
			for _, ob := range obs {
				outboundNames[ob.ID] = ob.Name
			}
		}
	}
	_, latestVer := s.listAgentReleases()
	loc := s.store.LoadTimezone(ctx)
	now := time.Unix(store.Now(), 0)
	quotaMap, quotaErr := s.store.BuildNodeQuotaSummariesBatch(ctx, nodes, now, loc)
	out := make([]nodeDTO, 0, len(nodes))
	for _, n := range nodes {
		dto := s.toNodeDTOWithPreload(n, warpByNode[n.ID], outboundNames)
		dto.ForwardCount = fwdCounts[n.ID]
		if latestVer != "" && strings.TrimSpace(n.AgentVersion) != "" && release.IsNewer(latestVer, n.AgentVersion) {
			dto.UpgradeAvailable = true
		}
		if u, ok := upgrades[n.ID]; ok {
			dto.UpgradeState = u.State
		}
		if quotaErr == nil {
			if qsum, ok := quotaMap[n.ID]; ok {
				dto.Quota = &qsum
			}
		}
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name        string `json:"name"`
		Address     string `json:"address"`
		CountryCode string `json:"country_code"`
		nodeQuotaPatch
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Address = strings.TrimSpace(req.Address)
	countryCode, ccErr := validateNodeCountryCode(req.CountryCode)
	if ccErr != "" {
		writeError(w, http.StatusBadRequest, "invalid_country_code", ccErr)
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if len([]rune(req.Name)) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name must not exceed 128 characters")
		return
	}
	if req.Address != "" {
		if len(req.Address) > 255 {
			writeError(w, http.StatusBadRequest, "bad_request", "address must not exceed 255 bytes")
			return
		}
		if !isValidNodeAddress(req.Address) {
			writeError(w, http.StatusBadRequest, "invalid_address", "address must be a valid domain name, IPv4, or IPv6")
			return
		}
	}
	var quotaCfg store.NodeQuotaConfig
	if req.nodeQuotaPatch.hasAny() {
		var errMsg string
		quotaCfg, errMsg = applyNodeQuotaPatch(store.NodeQuotaConfig{
			QuotaResetDay: 1,
			QuotaMode:     store.QuotaModeBoth,
			QuotaAction:   store.QuotaActionNone,
		}, req.nodeQuotaPatch)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, "bad_request", errMsg)
			return
		}
	}

	token, err := auth.RandomToken()
	if err != nil {
		s.log.Error("generate node token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	tokenEnc := s.encryptNodeToken(token)
	node, err := s.store.CreateNodeWithRegion(r.Context(), req.Name, req.Address, countryCode, auth.HashToken(token), tokenEnc)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "node name already exists")
			return
		}
		s.log.Error("create node failed", "name", req.Name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if req.nodeQuotaPatch.hasAny() {
		updated, qerr := s.store.UpdateNodeQuota(r.Context(), node.ID, quotaCfg)
		if qerr != nil {
			s.log.Error("update node quota on create failed", "node_id", node.ID, "err", qerr)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		node = updated
		loc := s.store.LoadTimezone(r.Context())
		if _, err := s.store.EvaluateNodeQuota(r.Context(), node.ID, time.Unix(store.Now(), 0), loc); err == nil {
			if refreshed, rerr := s.store.GetNode(r.Context(), node.ID); rerr == nil {
				node = refreshed
			}
		}
	}

	s.audit(r.Context(), admin.Username, "node.create", node.Name, map[string]any{
		"node_id":      node.ID,
		"address":      node.Address,
		"country_code": node.CountryCode,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, map[string]any{
		"node":                     s.toNodeDTO(r.Context(), node),
		"token":                    token,
		"install_command":          s.installCommand(r, token),
		"install_command_insecure": s.installCommandInsecure(r, token),
		"uninstall_command":        s.uninstallCommand(r),
		"master_url_configured":    s.masterURLConfigured(r),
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
	dto := s.toNodeDTO(r.Context(), node)
	if cnt, err := s.store.CountForwardsByNode(r.Context(), id); err == nil {
		dto.ForwardCount = cnt
	}
	_, latestVer := s.listAgentReleases()
	if latestVer != "" && strings.TrimSpace(node.AgentVersion) != "" && release.IsNewer(latestVer, node.AgentVersion) {
		dto.UpgradeAvailable = true
	}
	if u, err := s.store.GetLatestAgentUpgrade(r.Context(), id); err == nil {
		dto.UpgradeState = u.State
	}
	loc := s.store.LoadTimezone(r.Context())
	now := store.Now()
	todayMap, monthMap, _ := s.store.ForwardTrafficTotals(r.Context(), store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	hosted, err := s.store.ListForwardsByFilter(r.Context(), id, store.ForwardKindRelay)
	if err == nil {
		dto.RelaysHosted = s.toForwardDTOsWithChains(r.Context(), hosted, todayMap, monthMap)
	} else {
		dto.RelaysHosted = []forwardDTO{}
	}
	inboundRelays, err := s.store.ListRelaysInboundToNode(r.Context(), id)
	if err == nil {
		dto.RelaysInbound = s.toForwardDTOsWithChains(r.Context(), inboundRelays, todayMap, monthMap)
	} else {
		dto.RelaysInbound = []forwardDTO{}
	}
	if qsum, _, _, qerr := s.store.BuildNodeQuotaSummary(r.Context(), node, time.Unix(store.Now(), 0), loc); qerr == nil {
		dto.Quota = &qsum
	}
	configured := s.masterURLConfigured(r)
	plainToken := s.decryptNodeToken(node.TokenEnc)
	cmdToken := "<NODE_TOKEN>"
	if plainToken != "" {
		dto.Token = plainToken
		cmdToken = plainToken
	}
	dto.InstallCommand = s.installCommand(r, cmdToken)
	dto.InstallCommandInsecure = s.installCommandInsecure(r, cmdToken)
	dto.UninstallCommand = s.uninstallCommand(r)
	dto.MasterURLConfigured = &configured
	writeJSON(w, http.StatusOK, dto)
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
		Name         *string `json:"name"`
		Address      *string `json:"address"`
		RelayAddress *string `json:"relay_address"`
		CountryCode  *string `json:"country_code"`
		Enabled      *bool   `json:"enabled"`
		Sort         *int    `json:"sort"`
		RouteSetID   *int64  `json:"route_set_id"`
		nodeQuotaPatch
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	quotaCfg := nodeQuotaConfigFromNode(existing)
	if req.nodeQuotaPatch.hasAny() {
		var errMsg string
		quotaCfg, errMsg = applyNodeQuotaPatch(quotaCfg, req.nodeQuotaPatch)
		if errMsg != "" {
			writeError(w, http.StatusBadRequest, "bad_request", errMsg)
			return
		}
	}

	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	address := existing.Address
	if req.Address != nil {
		address = strings.TrimSpace(*req.Address)
	}
	relayAddress := existing.RelayAddress
	if req.RelayAddress != nil {
		relayAddress = strings.TrimSpace(*req.RelayAddress)
	}
	countryCode := existing.CountryCode
	if req.CountryCode != nil {
		var ccErr string
		countryCode, ccErr = validateNodeCountryCode(*req.CountryCode)
		if ccErr != "" {
			writeError(w, http.StatusBadRequest, "invalid_country_code", ccErr)
			return
		}
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	sort := existing.Sort
	if req.Sort != nil {
		sort = *req.Sort
	}
	if name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name cannot be empty")
		return
	}
	if len([]rune(name)) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name must not exceed 128 characters")
		return
	}
	if address != "" {
		if len(address) > 255 {
			writeError(w, http.StatusBadRequest, "bad_request", "address must not exceed 255 bytes")
			return
		}
		if !isValidNodeAddress(address) {
			writeError(w, http.StatusBadRequest, "invalid_address", "address must be a valid domain name, IPv4, or IPv6")
			return
		}
	}
	if len(relayAddress) > 255 {
		writeError(w, http.StatusBadRequest, "bad_request", "relay_address must not exceed 255 bytes")
		return
	}
	if relayAddress != "" && !isValidNodeAddress(relayAddress) {
		writeError(w, http.StatusBadRequest, "invalid_address", "relay_address must be a valid domain name, IPv4, or IPv6")
		return
	}

	// 校验 route_set_id 绑定：节点必须具备 routing.v1 能力，且不能存在出站环或跨节点绑定冲突。
	nextRouteSetID := existing.RouteSetID
	if req.RouteSetID != nil {
		if *req.RouteSetID > 0 {
			if !store.NodeHasCapability(existing.CapabilitiesJSON, wire.CapRouting) {
				writeError(w, http.StatusConflict, "agent_upgrade_required", "agent does not support routing.v1; please upgrade agent first")
				return
			}
			if _, err := s.store.GetRouteSet(r.Context(), *req.RouteSetID); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusNotFound, "not_found", "route set not found")
					return
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			if err := configbuild.ValidateNodeRouteSet(r.Context(), s.store, id, *req.RouteSetID); err != nil {
				if errors.Is(err, configbuild.ErrOutboundLoop) {
					writeError(w, http.StatusBadRequest, "outbound_loop", err.Error())
					return
				}
				writeError(w, http.StatusBadRequest, "bad_request", err.Error())
				return
			}
			v := *req.RouteSetID
			nextRouteSetID = &v
		} else {
			nextRouteSetID = nil
		}
	}

	updated, affectedRelayNodes, renamedInbounds, err := s.store.UpdateNodeConfigTxWithRegion(
		r.Context(), id, name, address, relayAddress, countryCode, enabled, sort, nextRouteSetID, quotaCfg, s.planAutoInboundRenames,
	)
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

	routeSetChanged := !equalInt64Ptr(existing.RouteSetID, updated.RouteSetID)
	quotaChanged := nodeQuotaConfigFromNode(existing) != nodeQuotaConfigFromNode(updated)
	enabledChanged := existing.Enabled != updated.Enabled
	addressChanged := existing.Address != updated.Address || existing.RelayAddress != updated.RelayAddress
	countryCodeChanged := existing.CountryCode != updated.CountryCode

	if routeSetChanged {
		if updated.RouteSetID != nil && *updated.RouteSetID > 0 && s.warpMgr != nil {
			s.warpMgr.EnsureForNodeRouteSet(r.Context(), id, *updated.RouteSetID)
		}
		s.applyChange(r.Context(), id)
		if refreshed, err := s.store.GetNode(r.Context(), id); err == nil {
			updated = refreshed
		}
	}

	if quotaChanged {
		loc := s.store.LoadTimezone(r.Context())
		qres, evalErr := s.store.EvaluateNodeQuota(r.Context(), id, time.Unix(store.Now(), 0), loc)
		if evalErr != nil {
			s.log.Warn("evaluate node quota after update failed", "node_id", id, "err", evalErr)
		} else {
			if refreshed, rerr := s.store.GetNode(r.Context(), id); rerr == nil {
				updated = refreshed
			}
			if qres.ConfigChanged {
				s.hub.NotifyConfigChanged(id)
			}
		}
	}

	if updated.CountryCode != "" && countryCodeChanged {
		s.BackfillInboundNamesForNode(r.Context(), updated.ID)
	}
	if renamedInbounds > 0 && !routeSetChanged {
		s.applyChange(r.Context(), updated.ID)
	}
	if enabledChanged && !updated.Enabled {
		s.hub.Kick(updated.ID)
	}
	for _, relayNodeID := range affectedRelayNodes {
		s.hub.NotifyConfigChanged(relayNodeID)
	}
	if addressChanged {
		if routingNodes, err := s.store.ListNodeIDsAffectedByTargetNode(r.Context(), updated.ID); err == nil && len(routingNodes) > 0 {
			s.applyChange(r.Context(), routingNodes...)
		}
	}

	s.audit(r.Context(), admin.Username, "node.update", updated.Name, map[string]any{
		"node_id":       updated.ID,
		"address":       updated.Address,
		"relay_address": updated.RelayAddress,
		"country_code":  updated.CountryCode,
		"enabled":       updated.Enabled,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, s.toNodeDTO(r.Context(), updated))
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
	if s.warpMgr != nil {
		s.warpMgr.UnregisterNodeAccounts(r.Context(), id)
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
	if s.diagCache != nil {
		s.diagCache.Delete(id)
	}
	if s.subLeak != nil {
		s.subLeak.invalidateNodeCache()
	}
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
	tokenEnc := s.encryptNodeToken(token)
	if err := s.store.UpdateNodeToken(r.Context(), id, auth.HashToken(token), tokenEnc); err != nil {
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
		"token":                    token,
		"install_command":          s.installCommand(r, token),
		"install_command_insecure": s.installCommandInsecure(r, token),
		"uninstall_command":        s.uninstallCommand(r),
		"master_url_configured":    s.masterURLConfigured(r),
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

func (s *Server) encryptNodeToken(token string) string {
	if token == "" || len(s.nodeTokenKey) == 0 {
		return ""
	}
	enc, err := auth.EncryptSecret(s.nodeTokenKey, []byte(token))
	if err != nil {
		s.log.Warn("encrypt node token failed", "err", err)
		return ""
	}
	return enc
}

func (s *Server) decryptNodeToken(enc string) string {
	if enc == "" || len(s.nodeTokenKey) == 0 {
		return ""
	}
	plain, err := auth.DecryptSecret(s.nodeTokenKey, enc)
	if err != nil {
		s.log.Warn("decrypt node token failed", "err", err)
		return ""
	}
	return string(plain)
}

// isValidNodeAddress 校验节点地址是否为合法 RFC 1123 主机名（允许单标签，如 Docker 服务名）、IPv4 或 IPv6。
func isValidNodeAddress(addr string) bool {
	return store.IsValidNodeAddress(addr)
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
