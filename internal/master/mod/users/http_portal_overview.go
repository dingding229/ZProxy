package users

import (
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"zproxy/internal/master/mod/auth"
)

func (s *HTTP) handlePortalOverview(w http.ResponseWriter, r *http.Request, user User, _ UserSession) {
	ctx := r.Context()
	loc := s.Store.LoadTimezone(ctx)
	now := s.Now()

	plans, err := s.Reader.ListUserPlans(ctx, user.ID, now, loc)
	if err != nil {
		s.ServerError(w, r, "handlePortalOverview", err)
		return
	}
	type planItem struct {
		ID             int64   `json:"id"`
		PlanName       string  `json:"plan_name"`
		Status         string  `json:"status"`
		QuotaBytes     int64   `json:"quota_bytes"`
		UsedBytes      int64   `json:"used_bytes"`
		RemainingBytes int64   `json:"remaining_bytes"`
		ExpiresAt      int64   `json:"expires_at"`
		PeriodKind     string  `json:"period_kind"`
		PeriodStart    int64   `json:"period_start"`
		NextResetAt    int64   `json:"next_reset_at"`
		RateMbps       float64 `json:"rate_mbps"`
	}
	planDTOs := make([]planItem, 0, len(plans))
	var totalQuota, totalUsed int64
	unlimited := false
	for _, p := range plans {
		effQuota := p.QuotaBytes + p.ExtraBytes
		rem := int64(-1)
		if effQuota > 0 {
			rem = effQuota - p.UsedBytes
			if rem < 0 {
				rem = 0
			}
		}
		if p.Status == s.PlanStatusActive {
			if effQuota > 0 {
				totalQuota += effQuota
			} else {
				unlimited = true
			}
			totalUsed += p.UsedBytes
		}
		planDTOs = append(planDTOs, planItem{
			ID:             p.ID,
			PlanName:       p.PlanName,
			Status:         p.Status,
			QuotaBytes:     effQuota,
			UsedBytes:      p.UsedBytes,
			RemainingBytes: rem,
			ExpiresAt:      p.ExpiresAt,
			PeriodKind:     p.PeriodKind,
			PeriodStart:    p.PeriodStart,
			NextResetAt:    p.PeriodEnd,
			RateMbps:       p.RateMbps,
		})
	}

	totalUp, totalDown, err := s.Reader.GetUserTotalTraffic(ctx, user.ID)
	if err != nil {
		if s.IsClientDisconnect(r, err) {
			return
		}
		s.Log.Error("portal get user total traffic failed", "op", "handlePortalOverview", "request_id", s.RequestID(r), "ip", s.ClientIP(r), "user_id", user.ID, "err", err)
	}

	// 近 30 天按天流量趋势（补齐连续 30 个自然日，无流量日为 0）
	nowT := time.Unix(now, 0).In(loc)
	todayStart := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)
	endDay := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 23, 59, 59, 0, loc).Unix()
	startDay := todayStart.AddDate(0, 0, -29).Unix()
	series, err := s.Reader.QueryTrafficSeries(ctx, user.ID, 0, 0, startDay, endDay, "day")
	if err != nil {
		if s.IsClientDisconnect(r, err) {
			return
		}
		s.Log.Error("portal query traffic series failed", "op", "handlePortalOverview", "request_id", s.RequestID(r), "ip", s.ClientIP(r), "user_id", user.ID, "err", err)
		series = nil
	}
	type dailyPoint struct {
		Ts   int64 `json:"ts"`
		Up   int64 `json:"up"`
		Down int64 `json:"down"`
	}
	byDay := make(map[int64]dailyPoint, len(series))
	for _, pt := range series {
		dayTs := s.DayStartUnix(pt.Time, loc)
		cur := byDay[dayTs]
		cur.Ts = dayTs
		cur.Up += pt.Up
		cur.Down += pt.Down
		byDay[dayTs] = cur
	}
	daily := make([]dailyPoint, 0, 30)
	for i := 29; i >= 0; i-- {
		dayTs := todayStart.AddDate(0, 0, -i).Unix()
		if pt, ok := byDay[dayTs]; ok {
			daily = append(daily, pt)
		} else {
			daily = append(daily, dailyPoint{Ts: dayTs})
		}
	}

	s.WriteJSON(w, http.StatusOK, map[string]any{
		"user":        toPortalUserDTO(user),
		"plans":       planDTOs,
		"total_quota": totalQuota,
		"total_used":  totalUsed,
		"unlimited":   unlimited,
		"total_up":    totalUp,
		"total_down":  totalDown,
		"daily_30d":   daily,
	})
}

func (s *HTTP) handlePortalSubscription(w http.ResponseWriter, r *http.Request, user User, _ UserSession) {
	ctx := r.Context()
	baseSubURL := s.BuildUserSubURL(r, user.SubToken)
	targetDTOs := s.Targets(baseSubURL)
	resp := map[string]any{
		"url":         baseSubURL,
		"sub_entries": user.SubEntries,
		"targets":     targetDTOs,
		"socks_user":  user.SocksUser,
		"socks_pass":  user.SocksPass,
	}
	if r.URL.Query().Get("preview") == "1" {
		rawTarget := r.URL.Query().Get("target")
		if target, nodes, err := s.Preview(ctx, user, rawTarget); err != nil {
			s.Log.Error("portal subscription preview build failed", "op", "handlePortalSubscription", "request_id", s.RequestID(r), "ip", s.ClientIP(r), "user_id", user.ID, "err", err)
		} else {

			resp["target"] = target
			resp["nodes"] = nodes
		}
	}
	s.WriteJSON(w, http.StatusOK, resp)
}

func (s *HTTP) handlePortalResetSubToken(w http.ResponseWriter, r *http.Request, user User, _ UserSession) {
	if !s.allowPortalSensitiveOp(user.ID, s.ClientIP(r)) {
		s.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		s.WriteError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}
	newToken, err := auth.RandomToken()
	if err != nil {
		s.ServerError(w, r, "handlePortalResetSubToken", err)
		return
	}
	if _, err := s.Store.ResetUserSubToken(r.Context(), user.ID, newToken); err != nil {
		s.ServerError(w, r, "handlePortalResetSubToken", err)
		return
	}
	if s.ClearUserAlertCooldown != nil {
		s.ClearUserAlertCooldown(user.ID)
	}
	s.Audit(r.Context(), "portal:"+user.Name, "portal.sub_token_reset", user.Name, map[string]any{"user_id": user.ID}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"sub_token": newToken,
		"url":       s.BuildUserSubURL(r, newToken),
	})
}

// handlePortalOnlineDevices 返回当前登录用户的在线设备列表（接入 V9B 在线 IP 数据源，仅本人只读，不暴露踢出等管理操作）。
func (s *HTTP) handlePortalOnlineDevices(w http.ResponseWriter, r *http.Request, user User, _ UserSession) {
	ctx := r.Context()
	nodes := s.Hub.UserOnlineNodes(user.ID)
	var conns int
	for _, n := range nodes {
		conns += n.Conns
	}
	entries, err := s.OnlineVisitors(ctx, user.ID)
	if err != nil {
		s.ServerError(w, r, "portal online sources", err)
		return
	}

	ipStrs := make([]string, 0, len(entries))
	for _, e := range entries {
		ipStrs = append(ipStrs, e.IP)
	}
	locByIP := make(map[string]string, len(ipStrs))
	if s.Geo != nil && len(ipStrs) > 0 {
		if res, gerr := s.Geo.LookupBatch(ipStrs); gerr == nil {
			for ip, info := range res {
				parts := make([]string, 0, 3)
				if info.Country != "" {
					parts = append(parts, info.Country)
				}
				if info.Region != "" && info.Region != info.Country {
					parts = append(parts, info.Region)
				}
				if info.City != "" && info.City != info.Region {
					parts = append(parts, info.City)
				}
				locByIP[ip] = strings.Join(parts, " ")
			}
		}
	}
	type portalDeviceDTO struct {
		IP         string `json:"ip"`
		Location   string `json:"location,omitempty"`
		LastSeenAt int64  `json:"last_seen_at,omitempty"`
	}
	devices := make([]portalDeviceDTO, 0, len(entries))
	for _, e := range entries {
		devices = append(devices, portalDeviceDTO{
			IP:         e.IP,
			Location:   locByIP[e.IP],
			LastSeenAt: e.LastSeen,
		})
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"available":    true,
		"devices":      devices,
		"online_conns": conns,
	})
}
