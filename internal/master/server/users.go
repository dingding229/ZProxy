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

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		s.log.Error("list users failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayMap, monthMap, err := s.store.UserTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc))
	if err != nil {
		s.log.Error("load user traffic totals failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
		Name           string `json:"name"`
		Note           string `json:"note"`
		MaxOnlineIPs   *int   `json:"max_online_ips"`
		OnlineIPAction string `json:"online_ip_action"`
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
		s.log.Error("generate user credentials failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	u.MaxOnlineIPs = req.MaxOnlineIPs
	u.OnlineIPAction = normAction
	created, err := s.store.CreateUser(r.Context(), u)
	if err != nil {
		if errors.Is(err, store.ErrPortRangeExhausted) {
			writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "user name already exists")
			return
		}
		s.log.Error("create user failed", "name", req.Name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	if affected, err := s.store.AffectedNodeIDsForUser(r.Context(), created.ID); err == nil {
		s.applyChange(r.Context(), affected...)
	}
	s.schedulePlanAccessRulesPush()

	s.audit(r.Context(), admin.Username, "user.create", created.Name, map[string]any{
		"user_id": created.ID,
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
		s.log.Error("get user failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
		s.log.Error("get user for update failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name              *string `json:"name"`
		Note              *string `json:"note"`
		Enabled           *bool   `json:"enabled"`
		SubEntries        *string `json:"sub_entries"`
		MaxOnlineIPs      *int    `json:"max_online_ips"`
		ClearMaxOnlineIPs bool    `json:"clear_max_online_ips"`
		OnlineIPAction    *string `json:"online_ip_action"`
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

	updated, err := s.store.UpdateUserWithSubEntries(r.Context(), id, name, note, enabled, subEntries)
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
		s.log.Error("update user failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	if updateOnlineIP {
		if err := s.store.UpdateUserOnlineIPLimit(r.Context(), id, nextMax, nextAction); err != nil {
			s.log.Error("update user online ip limit failed", "user_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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

	if existing.Enabled != updated.Enabled || existing.Name != updated.Name {
		affected, err := s.affectedNodeIDsForUserAll(r.Context(), updated.ID)
		if err != nil {
			s.log.Error("query affected nodes for user update failed", "user_id", updated.ID, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to query affected nodes")
			return
		}
		if len(affected) > 0 {
			s.applyChange(r.Context(), affected...)
			if existing.Enabled && !updated.Enabled {
				s.killUserConnsOnNodes(updated.ID, affected)
			}
		}
	}

	s.audit(r.Context(), admin.Username, "user.update", updated.Name, map[string]any{
		"user_id": updated.ID,
		"enabled": updated.Enabled,
	}, clientIPString(r))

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
		s.log.Error("get user for delete failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	affected, err := s.deleteUserCore(r.Context(), existing, admin.Username, clientIPString(r), nil)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("delete user failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
		s.log.Error("generate user credentials failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	updated, err := s.store.UpdateUserCredentials(r.Context(), id, creds)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("reset user credentials failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	if affected, err := s.store.AffectedNodeIDsForUser(r.Context(), updated.ID); err == nil {
		s.applyChange(r.Context(), affected...)
	}
	if routingNodes, err := s.store.ListNodeIDsAffectedByUserOutbound(r.Context(), updated.ID); err == nil && len(routingNodes) > 0 {
		s.applyChange(r.Context(), routingNodes...)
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
		s.log.Error("generate sub token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	updated, err := s.store.ResetUserSubToken(r.Context(), id, subToken)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("reset user sub token failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
