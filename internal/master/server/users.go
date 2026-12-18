package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) affectedNodeIDsForUserAll(ctx context.Context, userID int64) ([]int64, error) {
	var out []int64
	seen := make(map[int64]struct{})
	add := func(ids []int64) {
		for _, id := range ids {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	affected, err := s.store.AffectedNodeIDsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("affected nodes for user %d: %w", userID, err)
	}
	add(affected)
	routingNodes, err := s.store.ListNodeIDsAffectedByUserOutbound(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("outbound nodes for user %d: %w", userID, err)
	}
	add(routingNodes)
	return out, nil
}

func (s *Server) killUserConnsOnNodes(userID int64, nodeIDs []int64) {
	if s.hub == nil || len(nodeIDs) == 0 {
		return
	}
	for _, nid := range nodeIDs {
		_ = s.hub.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: userID})
	}
}

func (s *Server) deleteUserCore(ctx context.Context, existing store.User, actor, ip string, extraAudit map[string]any) ([]int64, error) {
	affected, err := s.affectedNodeIDsForUserAll(ctx, existing.ID)
	if err != nil {
		return nil, err
	}
	if err := s.store.DeleteUser(ctx, existing.ID); err != nil {
		return nil, err
	}
	detail := map[string]any{"user_id": existing.ID}
	for k, v := range extraAudit {
		detail[k] = v
	}
	s.audit(ctx, actor, "user.delete", existing.Name, detail, ip)
	return affected, nil
}

func (s *Server) applyChange(ctx context.Context, nodeIDs ...int64) {
	allIDs := append([]int64(nil), nodeIDs...)
	if relayNodes, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, nodeIDs); err == nil && len(relayNodes) > 0 {
		allIDs = append(allIDs, relayNodes...)
	}
	bumped, err := s.store.BumpNodesRevision(ctx, allIDs)
	if err != nil {
		s.log.Warn("bump nodes revision failed", "node_ids", allIDs, "err", err)
	}
	for _, id := range bumped {
		s.hub.NotifyConfigChanged(id)
	}
}

// notifyBumpedNodes 用于受影响落地节点已在 store 写事务内递增 revision 后的收尾（R2-26）：
// 仅通知已 bump 的节点，避免重复 bump；仅对未包含在内的关联中转节点单独递增 revision 并通知。
func (s *Server) notifyBumpedNodes(ctx context.Context, bumpedNodeIDs ...int64) {
	if len(bumpedNodeIDs) == 0 {
		return
	}
	seen := make(map[int64]struct{}, len(bumpedNodeIDs))
	alreadyBumped := make([]int64, 0, len(bumpedNodeIDs))
	for _, id := range bumpedNodeIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		alreadyBumped = append(alreadyBumped, id)
	}
	if len(alreadyBumped) == 0 {
		return
	}
	var extraRelays []int64
	if relayNodes, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, alreadyBumped); err == nil && len(relayNodes) > 0 {
		for _, rid := range relayNodes {
			if rid <= 0 {
				continue
			}
			if _, ok := seen[rid]; ok {
				continue
			}
			seen[rid] = struct{}{}
			extraRelays = append(extraRelays, rid)
		}
	}
	if len(extraRelays) > 0 {
		bumpedRelays, err := s.store.BumpNodesRevision(ctx, extraRelays)
		if err != nil {
			s.log.Warn("bump relay nodes revision failed", "node_ids", extraRelays, "err", err)
		}
		if s.hub != nil {
			for _, id := range bumpedRelays {
				s.hub.NotifyConfigChanged(id)
			}
		}
	}
	if s.hub != nil {
		for _, id := range alreadyBumped {
			s.hub.NotifyConfigChanged(id)
		}
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		s.serverError(w, r, "handleListUsers", err)
		return
	}
	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.UserTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.serverError(w, r, "handleListUsers", err)
		return
	}

	onlineMap := s.hub.OnlineUsersSummary()
	planMap, _ := s.store.GetUserPlanSummaries(ctx, now, loc)
	riskCfg := s.store.LoadSubLeakConfig(ctx)
	riskMap, _ := s.store.ComputeAllUsersSubRisk(ctx, riskCfg)

	out := make([]userListDTO, 0, len(users))
	for _, u := range users {
		t := todayMap[u.ID]
		m := monthMap[u.ID]
		on := onlineMap[u.ID]
		uPlans := planMap[u.ID]
		if uPlans == nil {
			uPlans = []store.UserPlanSummary{}
		}
		subRisk := riskMap[u.ID]
		if subRisk == "" {
			subRisk = store.SubRiskNone
		}
		out = append(out, userListDTO{
			ID:             u.ID,
			Name:           u.Name,
			Enabled:        u.Enabled,
			Note:           u.Note,
			MaxOnlineIPs:   u.MaxOnlineIPs,
			OnlineIPAction: u.OnlineIPAction,
			CreatedAt:      u.CreatedAt,
			UpdatedAt:      u.UpdatedAt,
			LastActiveAt:   u.LastActiveAt,
			Online:         on.Online,
			OnlineConns:    on.Conns,
			TodayUp:        t.Up,
			TodayDown:      t.Down,
			MonthUp:        m.Up,
			MonthDown:      m.Down,
			SubRisk:        subRisk,
			Plans:          uPlans,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		PortalPassword *string `json:"portal_password"`

		Name           string `json:"name"`
		Note           string `json:"note"`
		MaxOnlineIPs   *int   `json:"max_online_ips"`
		OnlineIPAction string `json:"online_ip_action"`
		SocksUser      string `json:"socks_user"`
		SocksPass      string `json:"socks_pass"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Note = strings.TrimSpace(req.Note)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if utf8.RuneCountInString(req.Name) > maxUserNameLen {
		writeError(w, http.StatusBadRequest, "bad_request", "name must be at most 128 characters")
		return
	}
	if utf8.RuneCountInString(req.Note) > maxUserNoteLen {
		writeError(w, http.StatusBadRequest, "bad_request", "note must be at most 1024 characters")
		return
	}

	if req.MaxOnlineIPs != nil && (*req.MaxOnlineIPs < 0 || *req.MaxOnlineIPs > 1000) {
		writeError(w, http.StatusBadRequest, "bad_request", "max_online_ips must be between 0 and 1000")
		return
	}
	normAction, ok := validateOnlineIPAction(req.OnlineIPAction, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "online_ip_action must be alert or reject")
		return
	}

	u, err := generateFullUserCreds(req.Name, req.Note)
	if err != nil {
		s.serverError(w, r, "handleCreateUser", err)
		return
	}
	if req.SocksUser != "" {
		if err := validateSocksUsername(req.SocksUser); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		u.SocksUser = req.SocksUser
	}
	if req.SocksPass != "" {
		if err := validateSocksPassword(req.SocksPass, u.SocksUser); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		u.SocksPass = req.SocksPass
	}
	if req.PortalPassword != nil && *req.PortalPassword == "" {
		req.PortalPassword = nil
	}
	hash, valid := s.portalPasswordHash(w, r, req.PortalPassword)
	if !valid {
		return
	}
	if hash != nil {
		u.PasswordHash = *hash
		u.LoginEnabled = true
	}
	u.MaxOnlineIPs = req.MaxOnlineIPs
	u.OnlineIPAction = normAction
	created, err := s.store.CreateUser(r.Context(), u)
	if err != nil {
		if errors.Is(err, store.ErrPortRangeExhausted) {
			writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, store.ErrSocksUserConflict) {
			writeError(w, http.StatusConflict, "socks_user_conflict", "Socks5 用户名已被其他用户使用")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "user name already exists")
			return
		}
		s.serverError(w, r, "handleCreateUser", err)
		return
	}

	if affected, aerr := s.affectedNodeIDsForUserAll(r.Context(), created.ID); aerr != nil {
		s.log.Warn("query affected nodes after create user failed", "user_id", created.ID, "request_id", RequestID(r), "err", aerr)
	} else if len(affected) > 0 {
		s.applyChange(r.Context(), affected...)
	}
	s.schedulePlanAccessRulesPush()

	s.audit(r.Context(), admin.Username, "user.create", created.Name, map[string]any{
		"user_id": created.ID, "password_set": hash != nil,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, s.toUserDetailDTO(created))
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleGetUser", err)
		return
	}
	writeJSON(w, http.StatusOK, s.toUserDetailDTOWithCtx(r.Context(), u))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	existing, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleUpdateUser", err)
		return
	}

	var req struct {
		PortalPassword *string `json:"portal_password"`

		Name              *string `json:"name"`
		Note              *string `json:"note"`
		Enabled           *bool   `json:"enabled"`
		SubEntries        *string `json:"sub_entries"`
		MaxOnlineIPs      *int    `json:"max_online_ips"`
		ClearMaxOnlineIPs bool    `json:"clear_max_online_ips"`
		OnlineIPAction    *string `json:"online_ip_action"`
		ExtSourcesAllowed *string `json:"ext_sources_allowed"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	note := existing.Note
	if req.Note != nil {
		note = strings.TrimSpace(*req.Note)
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	subEntries := existing.SubEntries
	if req.SubEntries != nil {
		se := strings.ToLower(strings.TrimSpace(*req.SubEntries))
		if !store.ValidSubEntries(se) {
			writeError(w, http.StatusBadRequest, "bad_request", "sub_entries must be one of direct, relay, both")
			return
		}
		subEntries = se
	}
	if name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name cannot be empty")
		return
	}
	if utf8.RuneCountInString(name) > maxUserNameLen {
		writeError(w, http.StatusBadRequest, "bad_request", "name must be at most 128 characters")
		return
	}
	if utf8.RuneCountInString(note) > maxUserNoteLen {
		writeError(w, http.StatusBadRequest, "bad_request", "note must be at most 1024 characters")
		return
	}

	// 先完成所有输入校验（包括在线 IP 限制字段），再执行写库，避免部分写入。
	updateOnlineIP := req.MaxOnlineIPs != nil || req.ClearMaxOnlineIPs || req.OnlineIPAction != nil
	var nextMax *int
	var nextAction string
	if updateOnlineIP {
		nextMax = existing.MaxOnlineIPs
		if req.ClearMaxOnlineIPs {
			nextMax = nil
		} else if req.MaxOnlineIPs != nil {
			if *req.MaxOnlineIPs < 0 || *req.MaxOnlineIPs > 1000 {
				writeError(w, http.StatusBadRequest, "bad_request", "max_online_ips must be between 0 and 1000")
				return
			}
			v := *req.MaxOnlineIPs
			nextMax = &v
		}
		nextAction = existing.OnlineIPAction
		if req.OnlineIPAction != nil {
			a, ok := validateOnlineIPAction(*req.OnlineIPAction, true)
			if !ok {
				writeError(w, http.StatusBadRequest, "bad_request", "online_ip_action must be alert or reject")
				return
			}
			nextAction = a
		}
	}

	var nextExtAllowed string
	updateExtAllowed := false
	if req.ExtSourcesAllowed != nil {
		v := strings.ToLower(strings.TrimSpace(*req.ExtSourcesAllowed))
		if !store.ValidExtSourcesAllowed(v) {
			writeError(w, http.StatusBadRequest, "bad_request", "ext_sources_allowed must be one of inherit, allow, deny")
			return
		}
		nextExtAllowed = v
		updateExtAllowed = true
	}

	if req.PortalPassword != nil && *req.PortalPassword == "" {
		req.PortalPassword = nil
	}
	hash, valid := s.portalPasswordHash(w, r, req.PortalPassword)
	if !valid {
		return
	}
	updated, err := s.store.UpdateUserWithPortalPassword(r.Context(), id, name, note, enabled, subEntries, hash)
	if err != nil {
		if errors.Is(err, store.ErrPortRangeExhausted) {
			writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "user name already exists")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleUpdateUser", err)
		return
	}

	// FA-B-M07：先对已提交的 enabled/name 变更完成节点推送与断连，避免后续在线 IP 限额写入失败时遗漏下发。
	if existing.Enabled != updated.Enabled || existing.Name != updated.Name {
		affected, aerr := s.affectedNodeIDsForUserAll(r.Context(), updated.ID)
		if aerr != nil {
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to query affected nodes", "handleUpdateUser", aerr, "user_id", updated.ID)
			return
		}
		if len(affected) > 0 {
			s.applyChange(r.Context(), affected...)
			if existing.Enabled && !updated.Enabled {
				s.killUserConnsOnNodes(updated.ID, affected)
			}
		}
	}

	if updateOnlineIP {
		if err := s.store.UpdateUserOnlineIPLimit(r.Context(), id, nextMax, nextAction); err != nil {
			s.serverError(w, r, "handleUpdateUser", err, "user_id", id)
			return
		}
		if reloaded, rerr := s.store.GetUser(r.Context(), id); rerr == nil {
			updated = reloaded
		}
		go func() {
			bgCtx, cancel := context.WithTimeout(s.baseCtx, 10*time.Second)
			defer cancel()
			s.hub.ReconcileOnlineIPPolicies(bgCtx)
		}()
	}

	if updateExtAllowed {
		var uerr error
		updated, uerr = s.store.UpdateUserExtSourcesAllowed(r.Context(), id, nextExtAllowed)
		if uerr != nil {
			s.serverError(w, r, "handleUpdateUser", uerr, "user_id", id)
			return
		}
	}

	auditDetail := map[string]any{
		"user_id": updated.ID,
		"enabled": updated.Enabled, "password_reset": hash != nil,
	}
	if updateExtAllowed {
		auditDetail["ext_sources_allowed"] = updated.ExtSourcesAllowed
	}
	s.audit(r.Context(), admin.Username, "user.update", updated.Name, auditDetail, clientIPString(r))

	writeJSON(w, http.StatusOK, s.toUserDetailDTO(updated))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	existing, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleDeleteUser", err)
		return
	}
	affected, err := s.deleteUserCore(r.Context(), existing, admin.Username, clientIPString(r), nil)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleDeleteUser", err)
		return
	}

	s.applyChange(r.Context(), affected...)
	s.schedulePlanAccessRulesPush()
	s.killUserConnsOnNodes(id, affected)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleResetUserCredentials(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	creds, err := generateProtocolCreds()
	if err != nil {
		s.serverError(w, r, "handleResetUserCredentials", err)
		return
	}
	updated, err := s.store.UpdateUserCredentials(r.Context(), id, creds)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleResetUserCredentials", err)
		return
	}

	if affected, aerr := s.affectedNodeIDsForUserAll(r.Context(), updated.ID); aerr != nil {
		s.log.Warn("query affected nodes after reset credentials failed", "user_id", updated.ID, "request_id", RequestID(r), "err", aerr)
	} else if len(affected) > 0 {
		s.applyChange(r.Context(), affected...)
	}

	s.audit(r.Context(), admin.Username, "user.reset_credentials", updated.Name, map[string]any{
		"user_id": updated.ID,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, s.toUserDetailDTO(updated))
}

func (s *Server) handleResetUserSubToken(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	subToken, err := auth.RandomToken()
	if err != nil {
		s.serverError(w, r, "handleResetUserSubToken", err)
		return
	}

	updated, err := s.store.ResetUserSubToken(r.Context(), id, subToken)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleResetUserSubToken", err)
		return
	}

	if s.subLeak != nil {
		s.subLeak.clearUserAlertCooldown(updated.ID)
	}
	s.audit(r.Context(), admin.Username, "user.reset_sub_token", updated.Name, map[string]any{
		"user_id": updated.ID,
	}, clientIPString(r))

	dto := s.toUserDetailDTO(updated)
	writeJSON(w, http.StatusOK, dto)
}

// ---------- 凭据生成 ----------
