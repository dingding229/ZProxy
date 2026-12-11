package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
)

func (s *Server) handleGetGeoData(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	recs, err := s.store.ListGeoData(ctx)
	if err != nil {
		s.serverError(w, r, "handleGetGeoData", err)
		return
	}
	siteSrc, _ := s.store.GetSetting(ctx, routing.SettingGeoSiteSource)
	ipSrc, _ := s.store.GetSetting(ctx, routing.SettingGeoIPSource)
	autoUpd, _ := s.store.GetSetting(ctx, routing.SettingGeoAutoUpdate)
	allowPrivate, _ := s.store.GetSetting(ctx, routing.SettingGeoAllowPrivateIP)
	warpVer, _ := s.store.GetSetting(ctx, routing.SettingWarpAPIVersion)
	if siteSrc == "" {
		siteSrc = "v2fly"
	}
	if ipSrc == "" {
		ipSrc = "loyalsoldier"
	}
	if warpVer == "" {
		warpVer = routing.DefaultWarpAPIVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files": recs,
		"settings": map[string]any{
			"geosite_source":   siteSrc,
			"geoip_source":     ipSrc,
			"auto_update":      autoUpd == "true",
			"allow_private_ip": strings.EqualFold(strings.TrimSpace(allowPrivate), "true"),
			"warp_api_version": warpVer,
		},
	})
}

func validateGeoSourceSetting(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len(v) > 1024 {
		return "", errors.New("geodata source length must not exceed 1024 characters")
	}
	if v == "" || v == "v2fly" || v == "loyalsoldier" {
		return v, nil
	}
	return validateHTTPURL(v)
}

func validateWarpAPIVersion(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len(v) > 64 {
		return "", errors.New("warp_api_version length must not exceed 64 characters")
	}
	for _, r := range v {
		if r == '/' || r == '\\' || r == '\'' || r == '"' || r <= 0x20 || r == 0x7f {
			return "", errors.New("warp_api_version contains invalid characters")
		}
	}
	return v, nil
}

func (s *Server) handlePutGeoDataSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		GeoSiteSource  *string `json:"geosite_source"`
		GeoIPSource    *string `json:"geoip_source"`
		AutoUpdate     *bool   `json:"auto_update"`
		AllowPrivateIP *bool   `json:"allow_private_ip"`
		WarpAPIVersion *string `json:"warp_api_version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	// 先做全部输入校验，再落库
	var siteVal, ipVal, warpVal *string
	if req.GeoSiteSource != nil {
		v, err := validateGeoSourceSetting(*req.GeoSiteSource)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "geosite_source: "+err.Error())
			return
		}
		siteVal = &v
	}
	if req.GeoIPSource != nil {
		v, err := validateGeoSourceSetting(*req.GeoIPSource)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "geoip_source: "+err.Error())
			return
		}
		ipVal = &v
	}
	if req.WarpAPIVersion != nil {
		v, err := validateWarpAPIVersion(*req.WarpAPIVersion)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		warpVal = &v
	}

	updates := map[string]string{}
	changed := map[string]any{}
	if siteVal != nil {
		updates[routing.SettingGeoSiteSource] = *siteVal
		changed["geosite_source"] = *siteVal
	}
	if ipVal != nil {
		updates[routing.SettingGeoIPSource] = *ipVal
		changed["geoip_source"] = *ipVal
	}
	if req.AutoUpdate != nil {
		updates[routing.SettingGeoAutoUpdate] = strconv.FormatBool(*req.AutoUpdate)
		changed["auto_update"] = *req.AutoUpdate
	}
	if req.AllowPrivateIP != nil {
		updates[routing.SettingGeoAllowPrivateIP] = strconv.FormatBool(*req.AllowPrivateIP)
		changed["allow_private_ip"] = *req.AllowPrivateIP
	}
	if warpVal != nil {
		updates[routing.SettingWarpAPIVersion] = *warpVal
		changed["warp_api_version"] = *warpVal
	}
	if len(updates) > 0 {
		if err := s.store.SetSettingsBatch(r.Context(), updates); err != nil {
			s.serverError(w, r, "handlePutGeoDataSettings", err)
			return
		}
	}
	s.audit(r.Context(), admin.Username, "geodata.settings_update", "geodata", changed, clientIPString(r))
	s.handleGetGeoData(w, r)
}

func (s *Server) handleUpdateGeoData(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Kind string `json:"kind"` // "" 表示同时更新 geosite 和 geoip
	}
	_ = decodeJSON(r, &req)

	kinds := []string{routing.GeoKindGeoSite, routing.GeoKindGeoIP}
	if req.Kind != "" {
		if req.Kind != routing.GeoKindGeoSite && req.Kind != routing.GeoKindGeoIP {
			writeError(w, http.StatusBadRequest, "bad_request", "kind must be geosite or geoip")
			return
		}
		kinds = []string{req.Kind}
	}

	updCtx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	var updated []store.GeoDataRecord
	for _, k := range kinds {
		rec, err := s.geoSvc.Update(updCtx, k)
		if err != nil {
			if errors.Is(err, routing.ErrGeoUpdateBusy) {
				writeError(w, http.StatusConflict, "geodata_busy", fmt.Sprintf("%s update is already in progress", k))
				return
			}
			s.log.Warn("update geodata failed", "kind", k, "err", err)
			if len(updated) > 0 {
				if nids, lerr := s.store.ListNodeIDsWithRouting(r.Context()); lerr == nil && len(nids) > 0 {
					s.applyChange(r.Context(), nids...)
				}
			}
			s.serverErrorWithCode(w, r, http.StatusBadGateway, "geodata_update_failed", fmt.Sprintf("%s: %v", k, err), "handleUpdateGeoData", err)
			return
		}
		updated = append(updated, rec)
	}
	// 递增所有带路由方案节点的 revision
	if nids, err := s.store.ListNodeIDsWithRouting(r.Context()); err == nil && len(nids) > 0 {
		s.applyChange(r.Context(), nids...)
	}
	s.audit(r.Context(), admin.Username, "geodata.update", "geodata", map[string]any{
		"kinds": kinds,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated})
}

func (s *Server) handleGeoDataCategories(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = routing.GeoKindGeoSite
	}
	if kind != routing.GeoKindGeoSite && kind != routing.GeoKindGeoIP {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be geosite or geoip")
		return
	}
	cats, err := s.geoSvc.Categories(r.Context(), kind)
	if err != nil {
		s.serverError(w, r, "handleGeoDataCategories", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":       kind,
		"categories": cats,
	})
}

// handleDownloadGeoData 提供公开的 /dl/geodata/<kind>-<sha256>.dat 下载（仅限数据库已登记的哈希）。
func (s *Server) handleDownloadGeoData(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("filename"))
	if !strings.HasSuffix(name, ".dat") {
		http.NotFound(w, r)
		return
	}
	base := strings.TrimSuffix(name, ".dat")
	kind, sha, ok := strings.Cut(base, "-")
	if !ok || (kind != routing.GeoKindGeoSite && kind != routing.GeoKindGeoIP) || len(sha) != 64 {
		http.NotFound(w, r)
		return
	}
	rec, err := s.store.GetGeoData(r.Context(), kind)
	if err != nil || !strings.EqualFold(rec.SHA256, sha) {
		http.NotFound(w, r)
		return
	}
	path := s.geoSvc.FilePath(kind, rec.SHA256)
	if _, err := os.Stat(path); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeFile(w, r, path)
}

type outboundNodeStatusDTO struct {
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	Online      bool   `json:"online"`
	Bound       bool   `json:"bound"`                 // 该节点的路由方案是否引用了此出站
	Available   bool   `json:"available"`             // 在该节点上是否可用（非跨节点绑定且 WARP 已就绪）
	WarpStatus  string `json:"warp_status,omitempty"` // pending | ready | failed
	WarpError   string `json:"warp_error,omitempty"`
	HealthOK    *bool  `json:"health_ok,omitempty"` // 心跳上报的可用性（nil 表示尚未探测）
	LatencyMs   int    `json:"latency_ms,omitempty"`
	HealthError string `json:"health_error,omitempty"`
	CheckedAt   int64  `json:"checked_at,omitempty"`
}
