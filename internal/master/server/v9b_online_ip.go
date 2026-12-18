package server

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) registerV9BRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/users/{id}/online-ips", s.handleGetUserOnlineIPs)
	mux.HandleFunc("POST /api/users/{id}/online-ips/kick", s.handleKickUserOnlineIP)
}

func validateOnlineIPAction(raw string, allowEmpty bool) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", allowEmpty
	}
	if v == wire.OnlineIPActionAlert || v == wire.OnlineIPActionReject {
		return v, true
	}
	return "", false
}

type onlineIPNodeRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type userOnlineIPDTO struct {
	IP          string            `json:"ip"`
	Country     string            `json:"country,omitempty"`
	CountryCode string            `json:"country_code,omitempty"`
	Region      string            `json:"region,omitempty"`
	City        string            `json:"city,omitempty"`
	ISP         string            `json:"isp,omitempty"`
	Nodes       []onlineIPNodeRef `json:"nodes"`
	FirstSeen   int64             `json:"first_seen"`
	LastSeen    int64             `json:"last_seen"`
	KickedUntil int64             `json:"kicked_until,omitempty"`
}

func (s *Server) handleGetUserOnlineIPs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	u, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleGetUserOnlineIPs", err)
		return
	}

	nodes, _ := s.store.ListNodes(ctx)
	nodeNameByID := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNameByID[n.ID] = n.Name
	}

	sources, err := s.sourceIndex(ctx, nodes)
	if err != nil {
		s.serverError(w, r, "online sources", err)
		return
	}
	rawIPs := sources.onlineVisitors(s.hub.ListUserOnlineIPs(ctx, userID))
	ipStrs := make([]string, 0, len(rawIPs))
	for _, item := range rawIPs {
		ipStrs = append(ipStrs, item.IP)
	}
	geoMap := map[string]struct {
		country, code, region, city, isp string
	}{}
	if s.ipgeo != nil && len(ipStrs) > 0 {
		if res, gerr := s.ipgeo.LookupBatch(ipStrs); gerr == nil {
			for ip, r := range res {
				geoMap[ip] = struct{ country, code, region, city, isp string }{
					country: r.Country,
					code:    r.CountryCode,
					region:  r.Region,
					city:    r.City,
					isp:     r.ISP,
				}
			}
		}
	}

	out := make([]userOnlineIPDTO, 0, len(rawIPs))
	for _, item := range rawIPs {
		nrefs := make([]onlineIPNodeRef, 0, len(item.NodeIDs))
		for _, nid := range item.NodeIDs {
			nrefs = append(nrefs, onlineIPNodeRef{ID: nid, Name: nodeNameByID[nid]})
		}
		g := geoMap[item.IP]
		out = append(out, userOnlineIPDTO{
			IP:          item.IP,
			Country:     g.country,
			CountryCode: g.code,
			Region:      g.region,
			City:        g.city,
			ISP:         g.isp,
			Nodes:       nrefs,
			FirstSeen:   item.FirstSeen,
			LastSeen:    item.LastSeen,
			KickedUntil: item.KickedUntil,
		})
	}

	limits, _ := s.store.LoadEffectiveOnlineIPLimits(ctx)
	eff := limits[userID]
	if eff.Action == "" {
		eff.Action = wire.OnlineIPActionAlert
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ips":                        out,
		"max_online_ips":             u.MaxOnlineIPs,
		"effective_max_online_ips":   eff.MaxOnlineIPs,
		"online_ip_action":           u.OnlineIPAction,
		"effective_online_ip_action": eff.Action,
		"online_window_sec":          s.store.LoadOnlineIPWindowSec(ctx),
	})
}

func (s *Server) handleKickUserOnlineIP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	userID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	u, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleKickUserOnlineIP", err)
		return
	}

	var req struct {
		IP          string `json:"ip"`
		DurationSec int    `json:"duration_sec"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	addr, perr := netip.ParseAddr(strings.TrimSpace(req.IP))
	if perr != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid ip address")
		return
	}
	ip := addr.Unmap().String()
	durSec := req.DurationSec
	if durSec <= 0 {
		durSec = 600
	}
	if durSec > 86400 {
		durSec = 86400
	}

	sources, err := s.sourceIndex(ctx, nil)
	if err != nil {
		s.serverError(w, r, "kick sources", err)
		return
	}
	if sources.classify(ip).SourceKind != "visitor" {
		writeError(w, http.StatusConflict, "protected_ip", "不能踢出或屏蔽中转服务器或外部入口地址")
		return
	}
	s.hub.KickUserIP(ctx, userID, ip, durSec)
	s.audit(ctx, admin.Username, "user.kick_ip", u.Name, map[string]any{
		"user_id":      u.ID,
		"ip":           ip,
		"duration_sec": durSec,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"ip":           ip,
		"duration_sec": durSec,
	})
}
