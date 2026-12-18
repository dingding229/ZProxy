package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/release"
)

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.serverError(w, r, "handleListNodes", err)
		return
	}
	batchActive := s.upgradeInFlight.Load()
	extras, anyWarp, _ := s.store.ListNodeListExtras(ctx)
	var warpByNode map[int64][]store.WarpAccount
	var outboundNames map[int64]string
	if anyWarp {
		warpByNode, _ = s.store.ListAllWarpAccounts(ctx)
		if len(warpByNode) > 0 {
			if obs, err := s.store.ListOutbounds(ctx); err == nil && len(obs) > 0 {
				outboundNames = make(map[int64]string, len(obs))
				for _, ob := range obs {
					outboundNames[ob.ID] = ob.Name
				}
			}
		}
	}
	_, latestVer := s.listAgentReleases()
	loc := s.store.LoadTimezone(ctx)
	globalACMode := s.store.LoadAccessControlMode(ctx)
	now := time.Unix(store.Now(), 0)
	quotaMap, quotaErr := s.store.BuildNodeQuotaSummariesBatch(ctx, nodes, now, loc)
	out := make([]nodeDTO, 0, len(nodes))
	for _, n := range nodes {
		ex := extras[n.ID]
		dto := s.toNodeDTOWithPreload(n, warpByNode[n.ID], outboundNames)
		s.applyNodeAccessControlState(globalACMode, n, &dto)
		dto.ForwardCount = ex.ForwardCount
		if latestVer != "" && strings.TrimSpace(n.AgentVersion) != "" && release.IsNewer(latestVer, n.AgentVersion) {
			dto.UpgradeAvailable = true
		}
		if ex.UpgradeState != "" {
			dto.UpgradeState = ex.UpgradeState
			dto.UpgradeTargetVersion = ex.UpgradeTargetVersion
			dto.UpgradeID = ex.UpgradeID
		}
		if quotaErr == nil {
			if qsum, ok := quotaMap[n.ID]; ok {
				dto.Quota = &qsum
			}
		}
		if s.portGuard != nil {
			if live := s.portGuard.LiveState(n.ID); live != "" {
				dto.PortGuardState = live
			}
		}
		if dto.PortGuardState == "" && ex.PortGuard != "" {
			dto.PortGuardState = ex.PortGuard
		}
		if dto.Online && ex.SnellInboundCount > 0 {
			if st, ok := s.hub.Status(n.ID); ok && HasSnellNFTMissingWarning(st.ConfigResult) {
				dto.SnellNFTMissing = true
			}
		}
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out, "batch_upgrade_active": batchActive})
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name        string `json:"name"`
		Address     string `json:"address"`
		EgressIPs   string `json:"egress_ips"`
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
	_, egressIPs, egressErr := store.NormalizeEgressIPs(req.EgressIPs)
	if egressErr != nil {
		writeError(w, http.StatusBadRequest, "invalid_egress_ips", egressErr.Error())
		return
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
		s.serverError(w, r, "handleCreateNode", err)
		return
	}
	tokenEnc := s.encryptNodeToken(token)

	ctx := r.Context()
	var quotaPtr *store.NodeQuotaConfig
	var loc *time.Location
	if req.nodeQuotaPatch.hasAny() {
		quotaPtr = &quotaCfg
		loc = s.store.LoadTimezone(ctx)
	}
	node, err := s.store.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{
		Name:        req.Name,
		Address:     req.Address,
		EgressIPs:   egressIPs,
		CountryCode: countryCode,
		TokenHash:   auth.HashToken(token),
		TokenEnc:    tokenEnc,
		Quota:       quotaPtr,
		Location:    loc,
		AuditActor:  admin.Username,
		AuditIP:     clientIPString(r),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "node name already exists")
			return
		}
		if errors.Is(err, store.ErrLimitExceeded) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handleCreateNode", err)
		return
	}

	if (node.Address != "" || node.EgressIPs != "") && s.ipBlock != nil {
		s.ipBlock.SchedulePushAll()
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"node":                             s.toNodeDTO(ctx, node),
		"token":                            token,
		"install_command":                  s.installCommand(r, token),
		"install_command_insecure":         s.installCommandInsecure(r, token),
		"uninstall_command":                s.uninstallCommand(r),
		"install_command_openwrt":          s.installCommandOpenWrt(r, token),
		"install_command_openwrt_insecure": s.installCommandOpenWrtInsecure(r, token),
		"uninstall_command_openwrt":        s.uninstallCommandOpenWrt(r),
		"master_url_configured":            s.masterURLConfigured(r),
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
		s.serverError(w, r, "handleGetNode", err)
		return
	}
	dto := s.toNodeDTO(r.Context(), node)
	if cnt, err := s.store.CountForwardsByNode(r.Context(), id); err == nil {
		dto.ForwardCount = cnt
	}
	if dto.Online {
		if snellCnt, err := s.store.CountEnabledSnellInboundsByNode(r.Context(), id); err == nil && snellCnt > 0 {
			if st, ok := s.hub.Status(id); ok && HasSnellNFTMissingWarning(st.ConfigResult) {
				dto.SnellNFTMissing = true
			}
		}
	}
	_, latestVer := s.listAgentReleases()
	if latestVer != "" && strings.TrimSpace(node.AgentVersion) != "" && release.IsNewer(latestVer, node.AgentVersion) {
		dto.UpgradeAvailable = true
	}
	if u, err := s.store.GetLatestAgentUpgrade(r.Context(), id); err == nil {
		dto.UpgradeState = u.State
		dto.UpgradeTargetVersion = u.TargetVersion
		dto.UpgradeID = u.ID
	}
	loc := s.store.LoadTimezone(r.Context())
	now := store.Now()
	hosted, hostedErr := s.store.ListForwardsByFilter(r.Context(), id)
	if hostedErr != nil {
		s.log.Warn("list hosted relays failed", "node_id", id, "request_id", RequestID(r), "err", hostedErr)
	}
	inboundRelays, inboundErr := s.store.ListRelaysInboundToNode(r.Context(), id)
	if inboundErr != nil {
		s.log.Warn("list inbound relays failed", "node_id", id, "request_id", RequestID(r), "err", inboundErr)
	}
	var todayMap, monthMap map[int64]store.TrafficPair
	if len(hosted) > 0 || len(inboundRelays) > 0 {
		var terr error
		todayMap, monthMap, terr = s.store.ForwardTrafficTotals(r.Context(), store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
		if terr != nil {
			s.log.Warn("query forward traffic totals failed", "node_id", id, "request_id", RequestID(r), "err", terr)
		}
	}
	if hostedErr == nil {
		dto.RelaysHosted = s.toForwardDTOsWithChains(r.Context(), hosted, todayMap, monthMap)
	} else {
		dto.RelaysHosted = []forwardDTO{}
	}
	if inboundErr == nil {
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
	dto.InstallCommandOpenWrt = s.installCommandOpenWrt(r, cmdToken)
	dto.InstallCommandOpenWrtInsecure = s.installCommandOpenWrtInsecure(r, cmdToken)
	dto.UninstallCommandOpenWrt = s.uninstallCommandOpenWrt(r)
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
		s.serverError(w, r, "handleUpdateNode", err)
		return
	}

	var req struct {
		Name         *string `json:"name"`
		Address      *string `json:"address"`
		RelayAddress *string `json:"relay_address"`
		EgressIPs    *string `json:"egress_ips"`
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
	egressIPs := existing.EgressIPs
	if req.EgressIPs != nil {
		var egressErr error
		_, egressIPs, egressErr = store.NormalizeEgressIPs(*req.EgressIPs)
		if egressErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_egress_ips", egressErr.Error())
			return
		}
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

	// 校验 route_set_id 绑定：不能存在出站环或跨节点绑定冲突。
	nextRouteSetID := existing.RouteSetID
	if req.RouteSetID != nil {
		if *req.RouteSetID > 0 {
			if _, err := s.store.GetRouteSet(r.Context(), *req.RouteSetID); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusNotFound, "not_found", "route set not found")
					return
				}
				s.serverError(w, r, "handleUpdateNode", err)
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
		r.Context(), id, name, address, relayAddress, egressIPs, countryCode, enabled, sort, nextRouteSetID, quotaCfg, s.planAutoInboundRenames,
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
		s.serverError(w, r, "handleUpdateNode", err)
		return
	}

	routeSetChanged := !equalInt64Ptr(existing.RouteSetID, updated.RouteSetID)
	quotaChanged := nodeQuotaConfigFromNode(existing) != nodeQuotaConfigFromNode(updated)
	enabledChanged := existing.Enabled != updated.Enabled
	addressChanged := existing.Address != updated.Address || existing.RelayAddress != updated.RelayAddress
	egressIPsChanged := existing.EgressIPs != updated.EgressIPs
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
		quotaActionToggled := (existing.QuotaExceeded && existing.QuotaAction == store.QuotaActionDisableInbounds) !=
			(updated.QuotaExceeded && updated.QuotaAction == store.QuotaActionDisableInbounds)
		loc := s.store.LoadTimezone(r.Context())
		qres, evalErr := s.store.EvaluateNodeQuota(r.Context(), id, time.Unix(store.Now(), 0), loc)
		if evalErr != nil {
			s.log.Warn("evaluate node quota after update failed", "node_id", id, "err", evalErr)
		} else {
			if refreshed, rerr := s.store.GetNode(r.Context(), id); rerr == nil {
				updated = refreshed
			}
		}
		if quotaActionToggled || (evalErr == nil && qres.ConfigChanged) {
			s.hub.NotifyConfigChanged(id)
			relayNodes, rerr := s.store.ListRangeRelayNodeIDsForLandingNodes(r.Context(), []int64{id})
			if rerr != nil {
				s.log.Warn("list range relay nodes for quota change failed", "node_id", id, "request_id", RequestID(r), "err", rerr)
			} else if len(relayNodes) > 0 {
				s.applyChange(r.Context(), relayNodes...)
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
	if addressChanged || egressIPsChanged {
		if s.ipBlock != nil {
			s.ipBlock.SchedulePushAll()
		}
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
		"egress_ips":    updated.EgressIPs,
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
		s.serverError(w, r, "handleDeleteNode", err)
		return
	}
	if s.warpMgr != nil {
		s.warpMgr.UnregisterNodeAccounts(r.Context(), id)
	}
	// FA-B-H02：必须在 DeleteNodeWithAffected 之前查受影响路由节点，否则级联删入站后 ON DELETE SET NULL 清空引用。
	routingNodes, rerr := s.store.ListNodeIDsAffectedByTargetNode(r.Context(), id)
	if rerr != nil {
		s.log.Warn("list routing nodes affected by node delete failed", "node_id", id, "request_id", RequestID(r), "err", rerr)
	}
	affectedRelayNodes, err := s.store.DeleteNodeWithAffected(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleDeleteNode", err)
		return
	}
	s.hub.Forget(id)
	s.hub.InvalidateRelaySourceIPCache()
	s.hub.ReconcileOnlineIPPolicies(r.Context())
	for _, nid := range affectedRelayNodes {
		s.hub.NotifyConfigChanged(nid)
	}
	if len(routingNodes) > 0 {
		s.applyChange(r.Context(), routingNodes...)
	}
	if s.ipBlock != nil {
		s.ipBlock.SchedulePushAll()
	}
	if s.ipList != nil {
		s.ipList.SchedulePushAll()
	}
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
