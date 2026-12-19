package routing

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func (s *HTTP) handleGetGeoData(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	recs, err := s.Store.ListGeoData(ctx)
	if err != nil {
		s.ServerError(w, r, "handleGetGeoData", err)
		return
	}
	siteSrc, _ := s.Store.GetSetting(ctx, SettingGeoSiteSource)
	ipSrc, _ := s.Store.GetSetting(ctx, SettingGeoIPSource)
	autoUpd, _ := s.Store.GetSetting(ctx, SettingGeoAutoUpdate)
	allowPrivate, _ := s.Store.GetSetting(ctx, SettingGeoAllowPrivateIP)
	warpVer, _ := s.Store.GetSetting(ctx, SettingWarpAPIVersion)
	if siteSrc == "" {
		siteSrc = "v2fly"
	}
	if ipSrc == "" {
		ipSrc = "loyalsoldier"
	}
	if warpVer == "" {
		warpVer = DefaultWarpAPIVersion
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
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

func (s *HTTP) validateGeoSourceSetting(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if len(v) > 1024 {
		return "", errors.New("geodata source length must not exceed 1024 characters")
	}
	if v == "" || v == "v2fly" || v == "loyalsoldier" {
		return v, nil
	}
	return s.ValidateHTTPURL(v)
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

func (s *HTTP) handlePutGeoDataSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		GeoSiteSource  *string `json:"geosite_source"`
		GeoIPSource    *string `json:"geoip_source"`
		AutoUpdate     *bool   `json:"auto_update"`
		AllowPrivateIP *bool   `json:"allow_private_ip"`
		WarpAPIVersion *string `json:"warp_api_version"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	// 先做全部输入校验，再落库
	var siteVal, ipVal, warpVal *string
	if req.GeoSiteSource != nil {
		v, err := s.validateGeoSourceSetting(*req.GeoSiteSource)
		if err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "geosite_source: "+err.Error())
			return
		}
		siteVal = &v
	}
	if req.GeoIPSource != nil {
		v, err := s.validateGeoSourceSetting(*req.GeoIPSource)
		if err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "geoip_source: "+err.Error())
			return
		}
		ipVal = &v
	}
	if req.WarpAPIVersion != nil {
		v, err := validateWarpAPIVersion(*req.WarpAPIVersion)
		if err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		warpVal = &v
	}

	updates := map[string]string{}
	changed := map[string]any{}
	if siteVal != nil {
		updates[SettingGeoSiteSource] = *siteVal
		changed["geosite_source"] = *siteVal
	}
	if ipVal != nil {
		updates[SettingGeoIPSource] = *ipVal
		changed["geoip_source"] = *ipVal
	}
	if req.AutoUpdate != nil {
		updates[SettingGeoAutoUpdate] = strconv.FormatBool(*req.AutoUpdate)
		changed["auto_update"] = *req.AutoUpdate
	}
	if req.AllowPrivateIP != nil {
		updates[SettingGeoAllowPrivateIP] = strconv.FormatBool(*req.AllowPrivateIP)
		changed["allow_private_ip"] = *req.AllowPrivateIP
	}
	if warpVal != nil {
		updates[SettingWarpAPIVersion] = *warpVal
		changed["warp_api_version"] = *warpVal
	}
	if len(updates) > 0 {
		if err := s.Store.SetSettingsBatch(r.Context(), updates); err != nil {
			s.ServerError(w, r, "handlePutGeoDataSettings", err)
			return
		}
	}
	s.Audit(r.Context(), admin, "geodata.settings_update", "geodata", changed, s.ClientIP(r))
	s.handleGetGeoData(w, r)
}

func (s *HTTP) handleUpdateGeoData(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		Kind string `json:"kind"` // "" 表示同时更新 geosite 和 geoip
	}
	_ = s.DecodeJSON(r, &req)

	kinds := []string{GeoKindGeoSite, GeoKindGeoIP}
	if req.Kind != "" {
		if req.Kind != GeoKindGeoSite && req.Kind != GeoKindGeoIP {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "kind must be geosite or geoip")
			return
		}
		kinds = []string{req.Kind}
	}

	updCtx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	var updated []GeoDataRecord
	for _, k := range kinds {
		rec, err := s.GeoSvc.Update(updCtx, k)
		if err != nil {
			if errors.Is(err, ErrGeoUpdateBusy) {
				s.WriteError(w, http.StatusConflict, "geodata_busy", fmt.Sprintf("%s update is already in progress", k))
				return
			}
			if len(updated) > 0 {
				if nids, lerr := s.Store.ListNodeIDsWithRouting(r.Context()); lerr == nil && len(nids) > 0 {
					s.ApplyChange(r.Context(), nids...)
				}
			}
			s.ServerErrorWithCode(w, r, http.StatusBadGateway, "geodata_update_failed", fmt.Sprintf("%s: %v", k, err), "handleUpdateGeoData", err, "kind", k)
			return
		}
		updated = append(updated, rec)
	}
	// 递增所有带路由方案节点的 revision
	if nids, err := s.Store.ListNodeIDsWithRouting(r.Context()); err == nil && len(nids) > 0 {
		s.ApplyChange(r.Context(), nids...)
	}
	s.Audit(r.Context(), admin, "geodata.update", "geodata", map[string]any{
		"kinds": kinds,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{"updated": updated})
}

func (s *HTTP) handleGeoDataCategories(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = GeoKindGeoSite
	}
	if kind != GeoKindGeoSite && kind != GeoKindGeoIP {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "kind must be geosite or geoip")
		return
	}
	cats, err := s.GeoSvc.Categories(r.Context(), kind)
	if err != nil {
		s.ServerError(w, r, "handleGeoDataCategories", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":       kind,
		"categories": cats,
	})
}

// handleDownloadGeoData 提供公开的 /dl/geodata/<kind>-<sha256>.dat 下载（仅限数据库已登记的哈希）。
func (s *HTTP) handleDownloadGeoData(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("filename"))
	if !strings.HasSuffix(name, ".dat") {
		http.NotFound(w, r)
		return
	}
	base := strings.TrimSuffix(name, ".dat")
	kind, sha, ok := strings.Cut(base, "-")
	if !ok || (kind != GeoKindGeoSite && kind != GeoKindGeoIP) || len(sha) != 64 {
		http.NotFound(w, r)
		return
	}
	rec, err := s.Store.GetGeoData(r.Context(), kind)
	if err != nil || !strings.EqualFold(rec.SHA256, sha) {
		http.NotFound(w, r)
		return
	}
	path := s.GeoSvc.FilePath(kind, rec.SHA256)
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
