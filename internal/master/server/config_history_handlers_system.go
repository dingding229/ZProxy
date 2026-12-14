package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) restoreAccessRuleFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.AccessRuleSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid access rule snapshot"}
	}
	mt, pat, act, st, errMsg := validateAccessRuleInput(snap.MatchType, snap.Pattern, snap.Action, snap.ScopeType, snap.ScopeID)
	if errMsg != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: errMsg}
	}
	if st == wire.AccessRuleScopePlan {
		if _, err := s.store.GetPlan(ctx, snap.ScopeID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "plan_not_found", Message: fmt.Sprintf("referenced plan %d no longer exists", snap.ScopeID)}
			}
			return HistoryRestoreResult{}, err
		}
	} else if st == wire.AccessRuleScopeUser {
		if _, err := s.store.GetUser(ctx, snap.ScopeID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "user_not_found", Message: fmt.Sprintf("referenced user %d no longer exists", snap.ScopeID)}
			}
			return HistoryRestoreResult{}, err
		}
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	_, err := s.store.GetAccessRule(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	model := store.AccessRule{
		ID:        id,
		Name:      strings.TrimSpace(snap.Name),
		MatchType: mt,
		Pattern:   pat,
		Action:    act,
		ScopeType: st,
		ScopeID:   snap.ScopeID,
		Priority:  snap.Priority,
		Enabled:   snap.Enabled,
		Remark:    strings.TrimSpace(snap.Remark),
	}

	if exists {
		updated, uerr := s.store.UpdateAccessRule(ctx, model)
		if uerr != nil {
			return HistoryRestoreResult{}, uerr
		}
		s.broadcastAccessRules(ctx)
		return HistoryRestoreResult{
			ObjectID:  strconv.FormatInt(updated.ID, 10),
			Recreated: false,
		}, nil
	}

	created, cerr := s.store.CreateAccessRule(ctx, model)
	if cerr != nil {
		return HistoryRestoreResult{}, cerr
	}
	s.broadcastAccessRules(ctx)
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建访问规则，新 ID 为 %d", created.ID),
	}, nil
}

// ---------- 6. Node ----------

func (s *Server) restoreNodeFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.NodeSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid node snapshot"}
	}
	snap.Name = strings.TrimSpace(snap.Name)
	snap.Address = strings.TrimSpace(snap.Address)
	snap.RelayAddress = strings.TrimSpace(snap.RelayAddress)
	if snap.Name == "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "name cannot be empty"}
	}
	if len([]rune(snap.Name)) > 128 {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "name must not exceed 128 characters"}
	}
	if snap.Address != "" && !isValidNodeAddress(snap.Address) {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_address", Message: "address must be a valid domain name, IPv4, or IPv6"}
	}
	if snap.RelayAddress != "" && !isValidNodeAddress(snap.RelayAddress) {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_address", Message: "relay_address must be a valid domain name, IPv4, or IPv6"}
	}
	_, egressIPs, egressErr := store.NormalizeEgressIPs(snap.EgressIPs)
	if egressErr != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_egress_ips", Message: egressErr.Error()}
	}
	countryCode, ccErr := validateNodeCountryCode(snap.CountryCode)
	if ccErr != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_country_code", Message: ccErr}
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	existing, err := s.store.GetNode(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	quotaCfg := store.NodeQuotaConfig{
		QuotaBytes:      snap.QuotaBytes,
		QuotaResetDay:   snap.QuotaResetDay,
		QuotaMode:       snap.QuotaMode,
		QuotaCalibBytes: snap.QuotaCalibBytes,
		QuotaAction:     snap.QuotaAction,
		RenewPrice:      snap.RenewPrice,
		RenewAt:         snap.RenewAt,
	}

	if snap.RouteSetID != nil && *snap.RouteSetID > 0 {
		if _, rerr := s.store.GetRouteSet(ctx, *snap.RouteSetID); rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "route_set_not_found", Message: fmt.Sprintf("referenced route_set %d no longer exists", *snap.RouteSetID)}
			}
			return HistoryRestoreResult{}, rerr
		}
		if exists {
			if verr := configbuild.ValidateNodeRouteSet(ctx, s.store, existing.ID, *snap.RouteSetID); verr != nil {
				code := "bad_request"
				if errors.Is(verr, configbuild.ErrOutboundLoop) {
					code = "outbound_loop"
				}
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: code, Message: verr.Error()}
			}
		}
	}

	if exists {
		// 保留当前节点的 token_hash 与 token_enc，不回写占位符；回滚地区/名称时自动格式入站名称在同一事务内跟随。
		updated, affectedRelays, _, uerr := s.store.UpdateNodeConfigTxWithRegion(ctx, existing.ID, snap.Name, snap.Address, snap.RelayAddress, egressIPs, countryCode, snap.Enabled, snap.Sort, snap.RouteSetID, quotaCfg, s.planAutoInboundRenames)
		if uerr != nil {
			if errors.Is(uerr, store.ErrConflict) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "node name already exists"}
			}
			return HistoryRestoreResult{}, uerr
		}
		if updated.CountryCode != "" {
			s.BackfillInboundNamesForNode(ctx, updated.ID)
		}
		if !updated.Enabled && s.hub != nil {
			s.hub.Kick(updated.ID)
		}
		if updated.RouteSetID != nil && *updated.RouteSetID > 0 && s.warpMgr != nil {
			s.warpMgr.EnsureForRouteSetNodes(ctx, *updated.RouteSetID)
		}
		affected := append([]int64{updated.ID}, affectedRelays...)
		if routingNodes, rerr := s.store.ListNodeIDsAffectedByTargetNode(ctx, updated.ID); rerr == nil && len(routingNodes) > 0 {
			affected = append(affected, routingNodes...)
		}
		if s.ipBlock != nil && (existing.Address != updated.Address || existing.RelayAddress != updated.RelayAddress || existing.EgressIPs != updated.EgressIPs) {
			s.ipBlock.SchedulePushAll()
		}
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
		}, nil
	}

	// 重建已删除节点：生成全新节点令牌，单事务写入完整字段（M12）
	token, terr := auth.RandomToken()
	if terr != nil {
		return HistoryRestoreResult{}, terr
	}
	tokenEnc := s.encryptNodeToken(token)
	created, cerr := s.store.CreateNodeFull(
		ctx,
		snap.Name, snap.Address, snap.RelayAddress, egressIPs, countryCode, auth.HashToken(token), tokenEnc,
		snap.Enabled, snap.Sort, snap.RouteSetID, quotaCfg,
	)
	if cerr != nil {
		if errors.Is(cerr, store.ErrConflict) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "node name already exists"}
		}
		return HistoryRestoreResult{}, cerr
	}
	if created.RouteSetID != nil && *created.RouteSetID > 0 && s.warpMgr != nil {
		s.warpMgr.EnsureForRouteSetNodes(ctx, *created.RouteSetID)
	}
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建节点，新 ID 为 %d（已生成全新节点令牌）", created.ID),
	}, nil
}

// ---------- 7. Setting ----------

func (s *Server) restoreSettingFromHistory(ctx context.Context, _ string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var rawMap map[string]string
	if err := json.Unmarshal(snapshot, &rawMap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid settings snapshot"}
	}
	if len(rawMap) == 0 {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "empty settings snapshot"}
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	updates := make(map[string]string, len(rawMap))
	trustedProxiesChanged := false
	backupChanged := false
	accessLogKeepChanged := false
	accessControlModeChanged := false
	adminPathChanged := false
	statusPageChanged := false
	nextAdminPath := s.AdminPath()
	nextPortalPath := s.PortalPath()
	nextStatusPageEnabled := s.StatusPageEnabled()

	for k, v := range rawMap {
		if store.IsRedactedPlaceholder(v) {
			// 敏感设置回滚时保留当前值，不回写占位符
			continue
		}
		switch k {
		case "panel_url", "sub_url":
			norm, err := validateHTTPURL(v)
			if err != nil {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: k + ": " + err.Error()}
			}
			updates[k] = norm
		case "timezone":
			tz := strings.TrimSpace(v)
			if tz != "" {
				if tz == "Local" {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "timezone must be a valid IANA timezone"}
				}
				if _, err := time.LoadLocation(tz); err != nil {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: fmt.Sprintf("invalid timezone %q", tz)}
				}
			}
			updates[k] = tz
		case "trusted_proxies":
			if v != "" {
				var list []string
				if err := json.Unmarshal([]byte(v), &list); err != nil {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "invalid trusted_proxies JSON"}
				}
				for _, entry := range list {
					if _, err := netip.ParsePrefix(entry); err != nil {
						if _, aerr := netip.ParseAddr(entry); aerr != nil {
							return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: fmt.Sprintf("invalid trusted_proxies CIDR %q", entry)}
						}
					}
				}
			}
			updates[k] = v
			trustedProxiesChanged = true
		case "trusted_proxies_auto", "trusted_proxies_cloudflare":
			updates[k] = v
			trustedProxiesChanged = true
		case releasesync.SettingReleaseProxy:
			raw := strings.TrimSpace(v)
			if raw != "" {
				pu, err := url.Parse(raw)
				if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https" && pu.Scheme != "socks5" && pu.Scheme != "socks5h") {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "agent_release_proxy must be a valid http(s) or socks5(h) proxy URL"}
				}
			}
			updates[k] = raw
		case backup.SettingEnabled, backup.SettingTime, backup.SettingKeep:
			updates[k] = v
			backupChanged = true
		case SettingAdminPathKey:
			validPath, verr := ValidateAdminPath(v)
			if verr != nil {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: verr.Error()}
			}
			updates[k] = validPath
			if validPath != s.AdminPath() {
				nextAdminPath = validPath
				adminPathChanged = true
			}
		case store.SettingOnlineIPWindowSec:
			n, perr := strconv.Atoi(strings.TrimSpace(v))
			if perr != nil || n < 60 || n > 3600 {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "online_ip_window_sec must be between 60 and 3600"}
			}
			updates[k] = strconv.Itoa(n)
		case "access_log_keep_days":
			updates[k] = v
			accessLogKeepChanged = true
		case store.SettingAccessControlMode:
			mode := strings.ToLower(strings.TrimSpace(v))
			if mode == "" {
				mode = wire.AccessControlModeStrict
			}
			if mode != wire.AccessControlModeStrict && mode != wire.AccessControlModeRemoteDNSCompat {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "access_control_mode must be 'strict' or 'remote_dns_compat'"}
			}
			updates[k] = mode
			accessControlModeChanged = true
		case store.SettingSnellSniffEnabled:
			t := strings.TrimSpace(v)
			enabled := !strings.EqualFold(t, "false") && t != "0"
			updates[k] = strconv.FormatBool(enabled)
			accessControlModeChanged = true
		case store.SettingPortalPath:
			validPP, verr := ValidatePortalPath(v)
			if verr != nil {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: verr.Error()}
			}
			updates[k] = validPP
			nextPortalPath = validPP
			statusPageChanged = true
		case store.SettingStatusPageEnabled:
			nextStatusPageEnabled = strings.EqualFold(strings.TrimSpace(v), "true")
			updates[k] = strconv.FormatBool(nextStatusPageEnabled)
			statusPageChanged = true
		case store.SettingStatusPageTitle,
			store.SettingStatusPageSubtitle, store.SettingStatusPageNodes, store.SettingStatusPageFields:
			updates[k] = v
			statusPageChanged = true
		case settingSubSecurityKey:
			updates[k] = v
		default:
			updates[k] = v
		}
	}

	if msg := validatePathAndStatusPageInvariants(nextAdminPath, nextPortalPath, nextStatusPageEnabled); msg != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusBadRequest,
			Code:    "bad_request",
			Message: msg,
		}
	}

	if err := s.store.SetSettingsBatch(ctx, updates); err != nil {
		return HistoryRestoreResult{}, err
	}
	if _, ok := updates[settingSubSecurityKey]; ok && s.subSec != nil {
		s.subSec.Reload(ctx)
	}
	if _, ok := updates[store.SettingIPBlockSettings]; ok && s.ipBlock != nil {
		s.ipBlock.SchedulePushAll()
	}
	if accessControlModeChanged {
		s.broadcastAccessRules(ctx)
	}

	snap := runtimeSettingsSnapshot{
		UpdateAdminPath:  adminPathChanged,
		AdminPath:        nextAdminPath,
		UpdatePortalPath: statusPageChanged,
		PortalPath:       nextPortalPath,
		ReloadStatusPage: statusPageChanged || adminPathChanged,
	}
	if trustedProxiesChanged && s.cfg != nil {
		saved, autoEnabled, cfEnabled := s.readTrustedProxiesFromStore(ctx)
		snap.UpdateTrustedProxies = true
		snap.TrustedProxies = saved
		snap.TrustedProxiesAuto = autoEnabled
		snap.TrustedProxiesCF = cfEnabled
	}
	ver := s.nextRuntimeSettingsVersion()
	s.publishRuntimeSettings(ctx, ver, snap)
	if backupChanged && s.backup != nil {
		s.backup.NotifySettingsChanged()
	}
	var msg string
	if adminPathChanged {
		// FA-B-M12：回滚日志不得打印隐藏后台路径明文。
		s.log.Info("admin_path rolled back", "admin_path", "***", "custom", nextAdminPath != "/")
		msg = fmt.Sprintf("管理后台路径已回滚为 %s，请使用新路径重新登录", nextAdminPath)
	}
	var affected []int64
	if accessLogKeepChanged && s.hub != nil {
		affected = s.hub.OnlineNodeIDs()
	}

	return HistoryRestoreResult{
		ObjectID:        "global",
		Recreated:       false,
		AffectedNodeIDs: dedupInt64(affected),
		Message:         msg,
	}, nil
}
