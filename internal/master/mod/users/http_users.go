package users

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"zproxy/internal/master/mod/auth"
	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

func (s *HTTP) affectedNodeIDsForUserAll(ctx context.Context, userID int64) ([]int64, error) {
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
	affected, err := s.Store.AffectedNodeIDsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("affected nodes for user %d: %w", userID, err)
	}
	add(affected)
	routingNodes, err := s.Reader.ListNodeIDsAffectedByUserOutbound(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("outbound nodes for user %d: %w", userID, err)
	}
	add(routingNodes)
	return out, nil
}

func (s *HTTP) killUserConnsOnNodes(userID int64, nodeIDs []int64) {
	if s.Hub == nil || len(nodeIDs) == 0 {
		return
	}
	for _, nid := range nodeIDs {
		_ = s.Hub.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: userID})
	}
}

func (s *HTTP) DeleteUserCore(ctx context.Context, existing User, actor, ip string, extraAudit map[string]any) ([]int64, error) {
	affected, err := s.affectedNodeIDsForUserAll(ctx, existing.ID)
	if err != nil {
		return nil, err
	}
	if err := s.Store.DeleteUser(ctx, existing.ID); err != nil {
		return nil, err
	}
	detail := map[string]any{"user_id": existing.ID}
	for k, v := range extraAudit {
		detail[k] = v
	}
	s.Audit(ctx, actor, "user.delete", existing.Name, detail, ip)
	return affected, nil
}

func (s *HTTP) handleListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		s.ServerError(w, r, "handleListUsers", err)
		return
	}
	loc := s.Store.LoadTimezone(ctx)
	now := s.Now()
	todayMap, monthMap, err := s.Reader.UserTrafficTotals(ctx, s.DayStartUnix(now, loc), s.MonthStartUnix(now, loc))
	if err != nil {
		s.ServerError(w, r, "handleListUsers", err)
		return
	}

	onlineMap := s.Hub.OnlineUsersSummary()
	planMap, _ := s.Reader.GetUserPlanSummaries(ctx, now, loc)
	riskMap, _ := s.Reader.ComputeAllUsersSubRisk(ctx)

	out := make([]userListDTO, 0, len(users))
	for _, u := range users {
		t := todayMap[u.ID]
		m := monthMap[u.ID]
		on := onlineMap[u.ID]
		uPlans := planMap[u.ID]
		if uPlans == nil {
			uPlans = []UserPlanSummary{}
		}
		subRisk := riskMap[u.ID]
		if subRisk == "" {
			subRisk = s.SubRiskNone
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
	s.WriteJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *HTTP) HandleCreateUser(w http.ResponseWriter, r *http.Request) {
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
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Note = strings.TrimSpace(req.Note)
	if req.Name == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	if utf8.RuneCountInString(req.Name) > maxUserNameLen {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "name must be at most 128 characters")
		return
	}
	if utf8.RuneCountInString(req.Note) > maxUserNoteLen {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "note must be at most 1024 characters")
		return
	}

	if req.MaxOnlineIPs != nil && (*req.MaxOnlineIPs < 0 || *req.MaxOnlineIPs > 1000) {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "max_online_ips must be between 0 and 1000")
		return
	}
	normAction, ok := s.ValidateOnlineIPAction(req.OnlineIPAction, true)
	if !ok {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "online_ip_action must be alert or reject")
		return
	}

	u, err := generateFullUserCreds(req.Name, req.Note)
	if err != nil {
		s.ServerError(w, r, "handleCreateUser", err)
		return
	}
	if req.SocksUser != "" {
		if err := validateSocksUsername(req.SocksUser); err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		u.SocksUser = req.SocksUser
	}
	if req.SocksPass != "" {
		if err := validateSocksPassword(req.SocksPass, u.SocksUser); err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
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
	created, err := s.Store.CreateUser(r.Context(), u)
	if err != nil {
		if errors.Is(err, ErrPortRangeExhausted) {
			s.WriteError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, ErrSocksUserConflict) {
			s.WriteError(w, http.StatusConflict, "socks_user_conflict", "Socks5 用户名已被其他用户使用")
			return
		}
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "user name already exists")
			return
		}
		s.ServerError(w, r, "handleCreateUser", err)
		return
	}

	if affected, aerr := s.affectedNodeIDsForUserAll(r.Context(), created.ID); aerr != nil {
		s.Log.Warn("query affected nodes after create user failed", "user_id", created.ID, "request_id", s.RequestID(r), "err", aerr)
	} else if len(affected) > 0 {
		s.ApplyChange(r.Context(), affected...)
	}
	s.SchedulePlanAccessRulesPush()

	s.Audit(r.Context(), admin.Username, "user.create", created.Name, map[string]any{
		"user_id": created.ID, "password_set": hash != nil,
	}, s.ClientIP(r))

	s.WriteJSON(w, http.StatusCreated, s.toUserDetailDTO(created))
}

func (s *HTTP) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	u, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleGetUser", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, s.toUserDetailDTOWithCtx(r.Context(), u))
}

func (s *HTTP) HandleUpdateUser(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	existing, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleUpdateUser", err)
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
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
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
		if !s.ValidSubEntries(se) {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "sub_entries must be one of direct, relay, both")
			return
		}
		subEntries = se
	}
	if name == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "name cannot be empty")
		return
	}
	if utf8.RuneCountInString(name) > maxUserNameLen {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "name must be at most 128 characters")
		return
	}
	if utf8.RuneCountInString(note) > maxUserNoteLen {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "note must be at most 1024 characters")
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
				s.WriteError(w, http.StatusBadRequest, "bad_request", "max_online_ips must be between 0 and 1000")
				return
			}
			v := *req.MaxOnlineIPs
			nextMax = &v
		}
		nextAction = existing.OnlineIPAction
		if req.OnlineIPAction != nil {
			a, ok := s.ValidateOnlineIPAction(*req.OnlineIPAction, true)
			if !ok {
				s.WriteError(w, http.StatusBadRequest, "bad_request", "online_ip_action must be alert or reject")
				return
			}
			nextAction = a
		}
	}

	var nextExtAllowed string
	updateExtAllowed := false
	if req.ExtSourcesAllowed != nil {
		v := strings.ToLower(strings.TrimSpace(*req.ExtSourcesAllowed))
		if !s.Store.ValidExtSourcesAllowed(v) {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "ext_sources_allowed must be one of inherit, allow, deny")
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
	updated, err := s.Store.UpdateUserWithPortalPassword(r.Context(), id, name, note, enabled, subEntries, hash)
	if err != nil {
		if errors.Is(err, ErrPortRangeExhausted) {
			s.WriteError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "user name already exists")
			return
		}
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleUpdateUser", err)
		return
	}

	// FA-B-M07：先对已提交的 enabled/name 变更完成节点推送与断连，避免后续在线 IP 限额写入失败时遗漏下发。
	if existing.Enabled != updated.Enabled || existing.Name != updated.Name {
		affected, aerr := s.affectedNodeIDsForUserAll(r.Context(), updated.ID)
		if aerr != nil {
			s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to query affected nodes", "handleUpdateUser", aerr, "user_id", updated.ID)
			return
		}
		if len(affected) > 0 {
			s.ApplyChange(r.Context(), affected...)
			if existing.Enabled && !updated.Enabled {
				s.killUserConnsOnNodes(updated.ID, affected)
			}
		}
	}

	if updateOnlineIP {
		if err := s.Store.UpdateUserOnlineIPLimit(r.Context(), id, nextMax, nextAction); err != nil {
			s.ServerError(w, r, "handleUpdateUser", err, "user_id", id)
			return
		}
		if reloaded, rerr := s.Store.GetUser(r.Context(), id); rerr == nil {
			updated = reloaded
		}
		go func() {
			bgCtx, cancel := context.WithTimeout(s.BaseCtx, 10*time.Second)
			defer cancel()
			s.Hub.ReconcileOnlineIPPolicies(bgCtx)
		}()
	}

	if updateExtAllowed {
		var uerr error
		updated, uerr = s.Store.UpdateUserExtSourcesAllowed(r.Context(), id, nextExtAllowed)
		if uerr != nil {
			s.ServerError(w, r, "handleUpdateUser", uerr, "user_id", id)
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
	s.Audit(r.Context(), admin.Username, "user.update", updated.Name, auditDetail, s.ClientIP(r))

	s.WriteJSON(w, http.StatusOK, s.toUserDetailDTO(updated))
}

func (s *HTTP) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	existing, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleDeleteUser", err)
		return
	}
	affected, err := s.DeleteUserCore(r.Context(), existing, admin.Username, s.ClientIP(r), nil)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleDeleteUser", err)
		return
	}

	s.ApplyChange(r.Context(), affected...)
	s.SchedulePlanAccessRulesPush()
	s.killUserConnsOnNodes(id, affected)

	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *HTTP) handleResetUserCredentials(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	creds, err := generateProtocolCreds()
	if err != nil {
		s.ServerError(w, r, "handleResetUserCredentials", err)
		return
	}
	updated, err := s.Store.UpdateUserCredentials(r.Context(), id, creds)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleResetUserCredentials", err)
		return
	}

	if affected, aerr := s.affectedNodeIDsForUserAll(r.Context(), updated.ID); aerr != nil {
		s.Log.Warn("query affected nodes after reset credentials failed", "user_id", updated.ID, "request_id", s.RequestID(r), "err", aerr)
	} else if len(affected) > 0 {
		s.ApplyChange(r.Context(), affected...)
	}

	s.Audit(r.Context(), admin.Username, "user.reset_credentials", updated.Name, map[string]any{
		"user_id": updated.ID,
	}, s.ClientIP(r))

	s.WriteJSON(w, http.StatusOK, s.toUserDetailDTO(updated))
}

func (s *HTTP) HandleResetUserSubToken(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	subToken, err := auth.RandomToken()
	if err != nil {
		s.ServerError(w, r, "handleResetUserSubToken", err)
		return
	}

	updated, err := s.Store.ResetUserSubToken(r.Context(), id, subToken)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleResetUserSubToken", err)
		return
	}

	if s.ClearUserAlertCooldown != nil {
		s.ClearUserAlertCooldown(updated.ID)
	}
	s.Audit(r.Context(), admin.Username, "user.reset_sub_token", updated.Name, map[string]any{
		"user_id": updated.ID,
	}, s.ClientIP(r))

	dto := s.toUserDetailDTO(updated)
	s.WriteJSON(w, http.StatusOK, dto)
}

// ---------- 凭据生成 ----------
