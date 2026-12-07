package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
)

const (
	maxTDQuerySpanSec   = 731 * 86400 // 最多 2 年（天表）
	maxTDPeakSpanSec    = 91 * 86400  // 峰值小时表最多 90 天
)

func (s *Server) registerTrafficDimensionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/traffic/servers", s.handleTrafficServers)
	mux.HandleFunc("GET /api/traffic/users", s.handleTrafficUsers)
	mux.HandleFunc("GET /api/traffic/inbounds", s.handleTrafficInbounds)
	mux.HandleFunc("GET /api/traffic/ips", s.handleTrafficIPs)
	mux.HandleFunc("GET /api/traffic/peaks", s.handleTrafficPeaks)
	mux.HandleFunc("GET /api/traffic/forwards", s.handleTrafficForwards)
	mux.HandleFunc("GET /api/traffic/unattributed", s.handleTrafficUnattributed)
}

type tdQueryParams struct {
	from      int64
	to        int64
	fromDay   int64
	toDay     int64
	nodeID    int64
	userID    int64
	inboundID int64
	loc       *time.Location
}

// parseTDQueryParams 解析 /api/traffic/* 通用筛选参数（range / from / to / node_id / user_id / inbound_id）。
func (s *Server) parseTDQueryParams(r *http.Request, defaultRange string, maxSpanSec int64) (tdQueryParams, error) {
	q := r.URL.Query()
	loc := s.store.LoadTimezone(r.Context())
	now := store.Now()
	nowT := time.Unix(now, 0).In(loc)

	var p tdQueryParams
	p.loc = loc

	parseOptPosInt64 := func(name string) (int64, error) {
		raw := strings.TrimSpace(q.Get(name))
		if raw == "" {
			return 0, nil
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return 0, fmt.Errorf("invalid %s", name)
		}
		return v, nil
	}

	var err error
	if p.nodeID, err = parseOptPosInt64("node_id"); err != nil {
		return p, err
	}
	if p.userID, err = parseOptPosInt64("user_id"); err != nil {
		return p, err
	}
	if p.inboundID, err = parseOptPosInt64("inbound_id"); err != nil {
		return p, err
	}

	rawFrom := strings.TrimSpace(q.Get("from"))
	rawTo := strings.TrimSpace(q.Get("to"))
	if rawFrom != "" || rawTo != "" {
		if rawTo != "" {
			v, err := strconv.ParseInt(rawTo, 10, 64)
			if err != nil || v <= 0 {
				return p, errors.New("invalid to")
			}
			p.to = v
		} else {
			p.to = now
		}
		if rawFrom != "" {
			v, err := strconv.ParseInt(rawFrom, 10, 64)
			if err != nil || v <= 0 {
				return p, errors.New("invalid from")
			}
			p.from = v
		} else {
			p.from = p.to - 29*86400
		}
	} else {
		preset := strings.TrimSpace(q.Get("range"))
		if preset == "" {
			preset = defaultRange
		}
		todayStart := store.DayStartUnix(now, loc)
		switch preset {
		case "today":
			p.from = todayStart
			p.to = now
		case "last_7d":
			p.from = todayStart - 6*86400
			p.to = now
		case "last_30d":
			p.from = todayStart - 29*86400
			p.to = now
		case "this_month":
			p.from = store.MonthStartUnix(now, loc)
			p.to = now
		case "last_month":
			thisMonthStart := time.Date(nowT.Year(), nowT.Month(), 1, 0, 0, 0, 0, loc)
			lastMonthStart := thisMonthStart.AddDate(0, -1, 0)
			p.from = lastMonthStart.Unix()
			p.to = thisMonthStart.Unix() - 1
		default:
			return p, fmt.Errorf("invalid range %q (expected today, last_7d, last_30d, this_month, last_month)", preset)
		}
	}

	if p.from > p.to {
		return p, errors.New("from must be <= to")
	}
	if maxSpanSec > 0 && p.to-p.from > maxSpanSec {
		return p, errors.New("time range exceeds maximum allowed span")
	}
	p.fromDay = store.DayStartUnix(p.from, loc)
	p.toDay = store.DayStartUnix(p.to, loc)
	return p, nil
}

func (s *Server) handleTrafficServers(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_30d", maxTDQuerySpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep, err := s.store.QueryServerTraffic(r.Context(), p.fromDay, p.toDay, p.nodeID, p.userID, p.loc)
	if err != nil {
		s.log.Error("query server traffic failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":    p.from,
		"to":      p.to,
		"summary": rep.Summary,
		"servers": rep.Servers,
		"daily":   rep.Daily,
	})
}

func (s *Server) handleTrafficUsers(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_30d", maxTDQuerySpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep, err := s.store.QueryUserTrafficDetail(r.Context(), p.fromDay, p.toDay, p.nodeID, p.userID)
	if err != nil {
		s.log.Error("query user traffic detail failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":  p.from,
		"to":    p.to,
		"users": rep.Users,
		"daily": rep.Daily,
	})
}

func (s *Server) handleTrafficInbounds(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_30d", maxTDQuerySpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep, err := s.store.QueryInboundTrafficDetail(r.Context(), p.fromDay, p.toDay, p.nodeID, p.userID, p.inboundID)
	if err != nil {
		s.log.Error("query inbound traffic detail failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":     p.from,
		"to":       p.to,
		"inbounds": rep.Inbounds,
		"daily":    rep.Daily,
	})
}

type trafficIPItemDTO struct {
	UserID    int64               `json:"user_id"`
	UserName  string              `json:"user_name"`
	Day       int64               `json:"day"`
	IP        string              `json:"ip"`
	FirstSeen int64               `json:"first_seen"`
	LastSeen  int64               `json:"last_seen"`
	MaxConns  int                 `json:"max_conns"`
	Geo       *ipgeo.LookupResult `json:"geo,omitempty"`
}

func (s *Server) handleTrafficIPs(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_30d", maxTDQuerySpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	q := r.URL.Query()
	limit := 100
	offset := 0
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 500 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 500")
			return
		}
		limit = v
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "offset must be >= 0")
			return
		}
		offset = v
	}
	ipFilter := strings.TrimSpace(q.Get("ip"))

	rows, total, err := s.store.QueryUserIPDaily(r.Context(), p.fromDay, p.toDay, p.userID, ipFilter, limit, offset)
	if err != nil {
		s.log.Error("query user_ip_daily failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	// 批量查询 ipgeo（复用 F4 服务；数据库不可用时优雅降级不报错）
	var geoMap map[string]ipgeo.LookupResult
	if s.ipgeo != nil && len(rows) > 0 {
		uniq := make([]string, 0, len(rows))
		seen := make(map[string]struct{}, len(rows))
		for _, row := range rows {
			if _, ok := seen[row.IP]; !ok {
				seen[row.IP] = struct{}{}
				uniq = append(uniq, row.IP)
			}
		}
		if res, gerr := s.ipgeo.LookupBatch(uniq); gerr == nil {
			geoMap = res
		} else if !errors.Is(gerr, ipgeo.ErrUnavailable) {
			s.log.Warn("ipgeo batch lookup for traffic ips failed", "err", gerr)
		}
	}

	items := make([]trafficIPItemDTO, 0, len(rows))
	for _, row := range rows {
		dto := trafficIPItemDTO{
			UserID:    row.UserID,
			UserName:  row.UserName,
			Day:       row.Day,
			IP:        row.IP,
			FirstSeen: row.FirstSeen,
			LastSeen:  row.LastSeen,
			MaxConns:  row.MaxConns,
		}
		if geoMap != nil {
			if g, ok := geoMap[row.IP]; ok {
				gc := g
				dto.Geo = &gc
			}
		}
		items = append(items, dto)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from":   p.from,
		"to":     p.to,
		"total":  total,
		"limit":  limit,
		"offset": offset,
		"items":  items,
	})
}

func (s *Server) handleTrafficPeaks(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_7d", maxTDPeakSpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	fromHour := store.HourStartUnix(p.from)
	toHour := store.HourStartUnix(p.to)
	rep, err := s.store.QueryTrafficPeaks(r.Context(), fromHour, toHour, p.nodeID, p.userID, p.inboundID)
	if err != nil {
		s.log.Error("query traffic peaks failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":                p.from,
		"to":                  p.to,
		"user_inbounds":       rep.UserInbounds,
		"user_inbound_series": rep.UserInboundSeries,
		"nodes":               rep.Nodes,
		"node_series":         rep.NodeSeries,
	})
}

func (s *Server) handleTrafficForwards(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_30d", maxTDQuerySpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep, err := s.store.QueryForwardTrafficDetail(r.Context(), p.fromDay, p.toDay, p.nodeID, p.loc)
	if err != nil {
		s.log.Error("query forward traffic detail failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":     p.from,
		"to":       p.to,
		"forwards": rep.Forwards,
		"daily":    rep.Daily,
	})
}

func (s *Server) handleTrafficUnattributed(w http.ResponseWriter, r *http.Request) {
	p, err := s.parseTDQueryParams(r, "last_30d", maxTDQuerySpanSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep, err := s.store.QueryUnattributedTraffic(r.Context(), p.fromDay, p.toDay, p.nodeID, p.loc)
	if err != nil {
		s.log.Error("query unattributed traffic failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from":  p.from,
		"to":    p.to,
		"nodes": rep.Nodes,
		"daily": rep.Daily,
	})
}
