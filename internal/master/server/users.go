package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

const (
	alnumChars      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlnumChars = "abcdefghijklmnopqrstuvwxyz0123456789"
	maxUserNameLen  = 128
	maxUserNoteLen  = 1024
)

type userListDTO struct {
	ID             int64                   `json:"id"`
	Name           string                  `json:"name"`
	Enabled        bool                    `json:"enabled"`
	Note           string                  `json:"note"`
	MaxOnlineIPs   *int                    `json:"max_online_ips"`
	OnlineIPAction string                  `json:"online_ip_action"`
	CreatedAt      int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
	LastActiveAt   int64                   `json:"last_active_at"`
	Online         bool                    `json:"online"`
	OnlineConns    int                     `json:"online_conns"`
	TodayUp        int64                   `json:"today_up"`
	TodayDown      int64                   `json:"today_down"`
	MonthUp        int64                   `json:"month_up"`
	MonthDown      int64                   `json:"month_down"`
	SubRisk        string                  `json:"sub_risk"`
	Plans          []store.UserPlanSummary `json:"plans"`
}

type userDetailDTO struct {
	ID             int64                   `json:"id"`
	Name           string                  `json:"name"`
	Enabled        bool                    `json:"enabled"`
	SubToken       string                  `json:"sub_token"`
	SubEntries     string                  `json:"sub_entries"`
	UUID           string                  `json:"uuid"`
	SSKey          string                  `json:"ss_key"`
	AnyTLSPass     string                  `json:"anytls_pass"`
	SocksUser      string                  `json:"socks_user"`
	SocksPass      string                  `json:"socks_pass"`
	SnellPSK       string                  `json:"snell_psk"`
	ShadowTLSPass  string                  `json:"shadowtls_pass"`
	Note           string                  `json:"note"`
	MaxOnlineIPs   *int                    `json:"max_online_ips"`
	OnlineIPAction string                  `json:"online_ip_action"`
	LoginEnabled   bool                    `json:"login_enabled"`
	HasPassword    bool                    `json:"has_password"`
	TOTPEnabled    bool                    `json:"totp_enabled"`
	CreatedAt      int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
	LastActiveAt   int64                   `json:"last_active_at"`
	Online         bool                    `json:"online"`
	OnlineConns    int                     `json:"online_conns"`
	OnlineNodes    []hub.UserOnlineNode    `json:"online_nodes"`
	SubRisk        string                  `json:"sub_risk"`
	Plans          []store.UserPlanSummary `json:"plans"`
}

func (s *Server) toUserDetailDTO(u store.User) userDetailDTO {
	nodes := s.hub.UserOnlineNodes(u.ID)
	var conns int
	for _, n := range nodes {
		conns += n.Conns
	}
	subRisk := store.SubRiskNone
	if s.store != nil {
		cfg := s.store.LoadSubLeakConfig(context.Background())
		if summary, err := s.store.ComputeUserSubRisk(context.Background(), u.ID, cfg); err == nil {
			subRisk = summary.Risk
		}
	}
	return userDetailDTO{
		ID:             u.ID,
		Name:           u.Name,
		Enabled:        u.Enabled,
		SubToken:       u.SubToken,
		SubEntries:     u.SubEntries,
		UUID:           u.UUID,
		SSKey:          u.SSKey,
		AnyTLSPass:     u.AnyTLSPass,
		SocksUser:      u.SocksUser,
		SocksPass:      u.SocksPass,
		SnellPSK:       u.SnellPSK,
		ShadowTLSPass:  u.ShadowTLSPass,
		Note:           u.Note,
		MaxOnlineIPs:   u.MaxOnlineIPs,
		OnlineIPAction: u.OnlineIPAction,
		LoginEnabled:   u.LoginEnabled,
		HasPassword:    u.PasswordHash != "",
		TOTPEnabled:    u.TOTPEnabled,
		CreatedAt:      u.CreatedAt,
		UpdatedAt:      u.UpdatedAt,
		LastActiveAt:   u.LastActiveAt,
		Online:         conns > 0,
		OnlineConns:    conns,
		OnlineNodes:    nodes,
		SubRisk:        subRisk,
		Plans:          s.loadUserPlanSummariesForDetail(context.Background(), u.ID),
	}
}

// applyChange 递增受影响节点的 revision 并通知 Hub 下发新配置（自动附带受影响的端口范围中转节点）。
func (s *Server) applyChange(ctx context.Context, nodeIDs ...int64) {
	allIDs := append([]int64(nil), nodeIDs...)
	if relayNodes, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, nodeIDs); err == nil && len(relayNodes) > 0 {
		allIDs = append(allIDs, relayNodes...)
	}
	seen := make(map[int64]bool, len(allIDs))
	for _, id := range allIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		if _, err := s.store.BumpNodeRevision(ctx, id); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.log.Warn("bump node revision failed", "node_id", id, "err", err)
			}
			continue
		}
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
	writeJSON(w, http.StatusOK, s.toUserDetailDTO(u))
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
		if affected, err := s.store.AffectedNodeIDsForUser(r.Context(), updated.ID); err == nil {
			s.applyChange(r.Context(), affected...)
		}
		if routingNodes, err := s.store.ListNodeIDsAffectedByUserOutbound(r.Context(), updated.ID); err == nil && len(routingNodes) > 0 {
			s.applyChange(r.Context(), routingNodes...)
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
	// 删除前先查受影响的节点（删除后 inbound_users 会被级联删除）
	affected, _ := s.store.AffectedNodeIDsForUser(r.Context(), id)
	routingAffected, _ := s.store.ListNodeIDsAffectedByUserOutbound(r.Context(), id)
	affected = append(affected, routingAffected...)

	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("delete user failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(r.Context(), affected...)

	s.audit(r.Context(), admin.Username, "user.delete", existing.Name, map[string]any{
		"user_id": id,
	}, clientIPString(r))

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

func generateFullUserCreds(name, note string) (store.User, error) {
	u, err := generateProtocolCreds()
	if err != nil {
		return store.User{}, err
	}
	subToken, err := auth.RandomToken()
	if err != nil {
		return store.User{}, err
	}
	u.Name = name
	u.Note = note
	u.Enabled = true
	u.SubToken = subToken
	return u, nil
}

func generateProtocolCreds() (store.User, error) {
	uuidStr, err := randomUUIDv4()
	if err != nil {
		return store.User{}, err
	}
	ssRaw := make([]byte, 32)
	if _, err := rand.Read(ssRaw); err != nil {
		return store.User{}, err
	}
	anytlsPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return store.User{}, err
	}
	socksSuffix, err := randomFromAlphabet(lowerAlnumChars, 8)
	if err != nil {
		return store.User{}, err
	}
	socksPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return store.User{}, err
	}
	snellPSK, err := randomFromAlphabet(alnumChars, 32)
	if err != nil {
		return store.User{}, err
	}
	shadowtlsPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return store.User{}, err
	}
	return store.User{
		UUID:          uuidStr,
		SSKey:         base64.StdEncoding.EncodeToString(ssRaw),
		AnyTLSPass:    anytlsPass,
		SocksUser:     "u" + socksSuffix,
		SocksPass:     socksPass,
		SnellPSK:      snellPSK,
		ShadowTLSPass: shadowtlsPass,
	}, nil
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomFromAlphabet(alphabet string, length int) (string, error) {
	max := big.NewInt(int64(len(alphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
