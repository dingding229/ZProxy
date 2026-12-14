package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/cfips"
	"zproxy/internal/master/config"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/master/updatecheck"
	"zproxy/internal/wire"
)

type settingsDTO struct {
	PanelURL                  string                     `json:"panel_url"`
	AdminPath                 string                     `json:"admin_path"`
	PortalPath                string                     `json:"portal_path"`
	StatusPageEnabled         bool                       `json:"status_page_enabled"`
	StatusPageTitle           string                     `json:"status_page_title"`
	StatusPageSubtitle        string                     `json:"status_page_subtitle"`
	StatusPageNodes           []store.StatusPageNodeItem `json:"status_page_nodes"`
	StatusPageFields          store.StatusPageFields     `json:"status_page_fields"`
	SubURL                    string                     `json:"sub_url"`
	SubNameTemplateDirect     string                     `json:"sub_name_template_direct"`
	SubNameTemplateRelay            string                     `json:"sub_name_template_relay"`
	SubShowPlanInfo                 bool                       `json:"sub_show_plan_info"`
	PortalExtSourcesEnabled         bool                       `json:"portal_ext_sources_enabled"`
	PortalExtSourcesMaxSources      int                        `json:"portal_ext_sources_max_sources"`
	PortalExtSourcesMaxNodes        int                        `json:"portal_ext_sources_max_nodes"`
	PortalExtSourcesMaxBytes        int                        `json:"portal_ext_sources_max_bytes"`
	PortalExtSourcesFetchTimeoutSec int                        `json:"portal_ext_sources_fetch_timeout_sec"`
	PortalExtSourcesMinRefreshMin   int                        `json:"portal_ext_sources_min_refresh_min"`
	PortalExtSourcesDefRefreshMin   int                        `json:"portal_ext_sources_default_refresh_min"`
	TrustedProxies            []string                   `json:"trusted_proxies"`
	TrustedProxiesAuto        bool                       `json:"trusted_proxies_auto"`
	TrustedProxiesCloudflare  bool                       `json:"trusted_proxies_cloudflare"`
	TrustedProxiesDetected    []config.DetectedProxy     `json:"trusted_proxies_detected"`
	CloudflareIPs             *cfips.Status              `json:"cloudflare_ips,omitempty"`
	Timezone                  string                     `json:"timezone"`
	BackupEnabled             bool                       `json:"backup_enabled"`
	BackupTime                string                     `json:"backup_time"`
	BackupKeep                int                        `json:"backup_keep"`
	IPGeoAutoUpdate           bool                       `json:"ipgeo_auto_update"`
	TrafficHourlyKeepDays     int                        `json:"traffic_hourly_keep_days"`
	TrafficDailyKeepDays      int                        `json:"traffic_daily_keep_days"`
	UserIPDailyKeepDays       int                        `json:"user_ip_daily_keep_days"`
	EventsRetentionDays       int                        `json:"events_retention_days"`
	ErrorLogsAutoResolveDays  int                        `json:"error_logs_auto_resolve_days"`
	AccessLogKeepDays         int                        `json:"access_log_keep_days"`
	AccessLogTotalBytes       uint64                     `json:"access_log_total_bytes"`
	AccessLogNodesReporting   int                        `json:"access_log_nodes_reporting"`
	ConfigHistoryMaxPerObject int                        `json:"config_history_max_per_object"`
	ConfigHistoryMaxDays      int                        `json:"config_history_max_days"`
	SubLeakWindowHours        int                        `json:"sub_leak_window_hours"`
	SubLeakIPThreshold        int                        `json:"sub_leak_ip_threshold"`
	SubLeakCountryThreshold   int                        `json:"sub_leak_country_threshold"`
	AgentReleaseProxy         string                     `json:"agent_release_proxy"`
	MasterUpdateCheckEnabled  bool                       `json:"master_update_check_enabled"`
	OnlineIPWindowSec         int                        `json:"online_ip_window_sec"`
	AccessControlMode         string                     `json:"access_control_mode"`
	AccessControlUnknownNodes []string                   `json:"access_control_unknown_nodes,omitempty"`
	SnellSniffEnabled         bool                       `json:"snell_sniff_enabled"`
	RestartRequired           bool                       `json:"restart_required,omitempty"`
}

func (s *Server) loadSettingsDTO(r *http.Request) (settingsDTO, error) {
	ctx := r.Context()
	panelURL, err := s.store.GetSetting(ctx, "panel_url")
	if err != nil {
		return settingsDTO{}, err
	}
	subURL, err := s.store.GetSetting(ctx, "sub_url")
	if err != nil {
		return settingsDTO{}, err
	}
	rawProxies, err := s.store.GetSetting(ctx, "trusted_proxies")
	if err != nil {
		return settingsDTO{}, err
	}
	rawProxiesAuto, err := s.store.GetSetting(ctx, "trusted_proxies_auto")
	if err != nil {
		return settingsDTO{}, err
	}
	trustedProxiesAuto := s.cfg.TrustedProxiesAuto
	if strings.TrimSpace(rawProxiesAuto) != "" {
		trustedProxiesAuto = !strings.EqualFold(strings.TrimSpace(rawProxiesAuto), "false")
	}
	rawProxiesCF, err := s.store.GetSetting(ctx, "trusted_proxies_cloudflare")
	if err != nil {
		return settingsDTO{}, err
	}
	trustedProxiesCF := s.cfg.TrustedProxiesCloudflare
	if strings.TrimSpace(rawProxiesCF) != "" {
		trustedProxiesCF = strings.EqualFold(strings.TrimSpace(rawProxiesCF), "true")
	}
	tz, err := s.store.GetSetting(ctx, "timezone")
	if err != nil {
		return settingsDTO{}, err
	}
	if tz == "" {
		tz = store.DefaultTimezone
	}
	proxies := []string{}
	if rawProxies != "" {
		_ = json.Unmarshal([]byte(rawProxies), &proxies)
		if proxies == nil {
			proxies = []string{}
		}
	}
	bcfg := backup.DefaultSettings()
	if s.backup != nil {
		if loaded, err := s.backup.LoadSettings(ctx); err != nil {
			return settingsDTO{}, err
		} else {
			bcfg = loaded
		}
	}
	ipgeoAutoRaw, err := s.store.GetSetting(ctx, "ipgeo.auto_update")
	if err != nil {
		return settingsDTO{}, err
	}
	subTmplDirect, err := s.store.GetSetting(ctx, subscription.SettingNameTemplateDirect)
	if err != nil {
		return settingsDTO{}, err
	}
	if subTmplDirect == "" {
		subTmplDirect = subscription.DefaultNameTemplateDirect
	}
	subTmplRelay, err := s.store.GetSetting(ctx, subscription.SettingNameTemplateRelay)
	if err != nil {
		return settingsDTO{}, err
	}
	if subTmplRelay == "" {
		subTmplRelay = subscription.DefaultNameTemplateRelay
	}
	subShowPlanInfoRaw, err := s.store.GetSetting(ctx, subscription.SettingShowPlanInfo)
	if err != nil {
		return settingsDTO{}, err
	}
	retCfg := s.store.LoadTrafficRetention(ctx)
	eventsKeepDays := 90
	if rawDays, err := s.store.GetSetting(ctx, "events_retention_days"); err != nil {
		return settingsDTO{}, err
	} else if rawDays != "" {
		if d, err := strconv.Atoi(strings.TrimSpace(rawDays)); err == nil && d > 0 {
			eventsKeepDays = d
		}
	}
	relProxy, err := s.store.GetSetting(ctx, releasesync.SettingReleaseProxy)
	if err != nil {
		return settingsDTO{}, err
	}
	detected := s.cfg.DetectedTrustedProxies()
	if detected == nil {
		detected = []config.DetectedProxy{}
	}
	histRet := s.store.LoadHistoryRetention(ctx)
	subLeakCfg := s.store.LoadSubLeakConfig(ctx)
	accessLogBytes, accessLogNodes := s.sumAccessLogUsage(ctx)
	spCfg, err := s.store.LoadStatusPageConfig(ctx)
	if err != nil {
		return settingsDTO{}, err
	}
	acMode := s.store.LoadAccessControlMode(ctx)
	unknownNodes := []string{}
	if acMode == wire.AccessControlModeStrict {
		nodes, nerr := s.store.ListNodes(ctx)
		if nerr != nil {
			s.log.Warn("list nodes for access control status check failed", "request_id", RequestID(r), "err", nerr)
		} else {
			for _, n := range nodes {
				if !n.Enabled {
					continue
				}
				var st hub.NodeStatus
				var hasStatus bool
				if s.hub != nil {
					st, hasStatus = s.hub.Status(n.ID)
				}
				if !st.Online && n.LastSeenAt <= 0 {
					continue
				}
				_, applied, _ := computeNodeAccessControlState(acMode, n.Revision, st, hasStatus)
				if applied == "unknown" {
					unknownNodes = append(unknownNodes, n.Name)
				}
			}
		}
	}
	var cfStatus *cfips.Status
	if s.cfips != nil {
		st := s.cfips.Status(ctx)
		cfStatus = &st
	} else {
		st := cfips.New(s.cfg, s.store, s.log).Status(ctx)
		cfStatus = &st
	}
	extEnabled := false
	extLim := extsub.DefaultLimits()
	if s.extSub != nil {
		extEnabled, extLim = s.extSub.LoadSettings(ctx)
	}
	return settingsDTO{
		PanelURL:                        panelURL,
		AdminPath:                       s.AdminPath(),
		PortalPath:                      s.PortalPath(),
		StatusPageEnabled:               spCfg.Enabled,
		StatusPageTitle:                 spCfg.Title,
		StatusPageSubtitle:              spCfg.Subtitle,
		StatusPageNodes:                 spCfg.Nodes,
		StatusPageFields:                spCfg.Fields,
		SubURL:                          subURL,
		SubNameTemplateDirect:           subTmplDirect,
		SubNameTemplateRelay:            subTmplRelay,
		SubShowPlanInfo:                 strings.EqualFold(strings.TrimSpace(subShowPlanInfoRaw), "true"),
		PortalExtSourcesEnabled:         extEnabled,
		PortalExtSourcesMaxSources:      extLim.MaxSources,
		PortalExtSourcesMaxNodes:        extLim.MaxNodes,
		PortalExtSourcesMaxBytes:        extLim.MaxBytes,
		PortalExtSourcesFetchTimeoutSec: extLim.FetchTimeoutSec,
		PortalExtSourcesMinRefreshMin:   extLim.MinRefreshMin,
		PortalExtSourcesDefRefreshMin:   extLim.DefaultRefreshMin,
		TrustedProxies:            proxies,
		TrustedProxiesAuto:        trustedProxiesAuto,
		TrustedProxiesCloudflare:  trustedProxiesCF,
		TrustedProxiesDetected:    detected,
		CloudflareIPs:             cfStatus,
		Timezone:                  tz,
		BackupEnabled:             bcfg.Enabled,
		BackupTime:                bcfg.Time,
		BackupKeep:                bcfg.Keep,
		IPGeoAutoUpdate:           ipgeoAutoRaw == "true",
		TrafficHourlyKeepDays:     retCfg.HourlyKeepDays,
		TrafficDailyKeepDays:      retCfg.DailyKeepDays,
		UserIPDailyKeepDays:       retCfg.UserIPDailyKeepDays,
		EventsRetentionDays:       eventsKeepDays,
		ErrorLogsAutoResolveDays:  s.store.LoadErrorLogAutoResolveDays(ctx),
		AccessLogKeepDays:         loadAccessLogKeepDays(ctx, s.store),
		AccessLogTotalBytes:       accessLogBytes,
		AccessLogNodesReporting:   accessLogNodes,
		ConfigHistoryMaxPerObject: histRet.MaxPerObject,
		ConfigHistoryMaxDays:      histRet.MaxDays,
		SubLeakWindowHours:        subLeakCfg.WindowHours,
		SubLeakIPThreshold:        subLeakCfg.IPThreshold,
		SubLeakCountryThreshold:   subLeakCfg.CountryThreshold,
		AgentReleaseProxy:         relProxy,
		MasterUpdateCheckEnabled:  s.updateCheck == nil || s.updateCheck.IsEnabled(ctx),
		OnlineIPWindowSec:         s.store.LoadOnlineIPWindowSec(ctx),
		AccessControlMode:         acMode,
		AccessControlUnknownNodes: unknownNodes,
		SnellSniffEnabled:         s.store.LoadSnellSniffEnabled(ctx),
	}, nil
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	dto, err := s.loadSettingsDTO(r)
	if err != nil {
		s.serverError(w, r, "handleGetSettings", err)
		return
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	var req struct {
		PanelURL                  *string                     `json:"panel_url"`
		AdminPath                 *string                     `json:"admin_path"`
		PortalPath                *string                     `json:"portal_path"`
		StatusPageEnabled         *bool                       `json:"status_page_enabled"`
		StatusPageTitle           *string                     `json:"status_page_title"`
		StatusPageSubtitle        *string                     `json:"status_page_subtitle"`
		StatusPageNodes           *[]store.StatusPageNodeItem `json:"status_page_nodes"`
		StatusPageFields          *store.StatusPageFields     `json:"status_page_fields"`
		SubURL                    *string                     `json:"sub_url"`
		SubNameTemplateDirect     *string                     `json:"sub_name_template_direct"`
		SubNameTemplateRelay            *string                     `json:"sub_name_template_relay"`
		SubShowPlanInfo                 *bool                       `json:"sub_show_plan_info"`
		PortalExtSourcesEnabled         *bool                       `json:"portal_ext_sources_enabled"`
		PortalExtSourcesMaxSources      *int                        `json:"portal_ext_sources_max_sources"`
		PortalExtSourcesMaxNodes        *int                        `json:"portal_ext_sources_max_nodes"`
		PortalExtSourcesMaxBytes        *int                        `json:"portal_ext_sources_max_bytes"`
		PortalExtSourcesFetchTimeoutSec *int                        `json:"portal_ext_sources_fetch_timeout_sec"`
		PortalExtSourcesMinRefreshMin   *int                        `json:"portal_ext_sources_min_refresh_min"`
		PortalExtSourcesDefRefreshMin   *int                        `json:"portal_ext_sources_default_refresh_min"`
		TrustedProxies            *[]string                   `json:"trusted_proxies"`
		TrustedProxiesAuto        *bool                       `json:"trusted_proxies_auto"`
		TrustedProxiesCloudflare  *bool                       `json:"trusted_proxies_cloudflare"`
		CloudflareIPsInterval     *string                     `json:"cloudflare_ips_interval"`
		Timezone                  *string                     `json:"timezone"`
		BackupEnabled             *bool                       `json:"backup_enabled"`
		BackupTime                *string                     `json:"backup_time"`
		BackupKeep                *int                        `json:"backup_keep"`
		IPGeoAutoUpdate           *bool                       `json:"ipgeo_auto_update"`
		TrafficHourlyKeepDays     *int                        `json:"traffic_hourly_keep_days"`
		TrafficDailyKeepDays      *int                        `json:"traffic_daily_keep_days"`
		UserIPDailyKeepDays       *int                        `json:"user_ip_daily_keep_days"`
		EventsRetentionDays       *int                        `json:"events_retention_days"`
		ErrorLogsAutoResolveDays  *int                        `json:"error_logs_auto_resolve_days"`
		AccessLogKeepDays         *int                        `json:"access_log_keep_days"`
		ConfigHistoryMaxPerObject *int                        `json:"config_history_max_per_object"`
		ConfigHistoryMaxDays      *int                        `json:"config_history_max_days"`
		SubLeakWindowHours        *int                        `json:"sub_leak_window_hours"`
		SubLeakIPThreshold        *int                        `json:"sub_leak_ip_threshold"`
		SubLeakCountryThreshold   *int                        `json:"sub_leak_country_threshold"`
		AgentReleaseSource        *string                     `json:"agent_release_source"`
		OnlineIPWindowSec         *int                        `json:"online_ip_window_sec"`
		AgentReleaseProxy         *string                     `json:"agent_release_proxy"`
		MasterUpdateCheckEnabled  *bool                       `json:"master_update_check_enabled"`
		AccessControlMode         *string                     `json:"access_control_mode"`
		SnellSniffEnabled         *bool                       `json:"snell_sniff_enabled"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid settings payload: %v", err))
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid settings payload: trailing data")
		return
	}

	// M08：串行化设置读取、校验、落库与运行态发布，防止并发 PUT /api/settings 用旧快照覆盖可信代理/路径等内存态。
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	cur, err := s.loadSettingsDTO(r)
	if err != nil {
		s.serverError(w, r, "handlePutSettings", err)
		return
	}

	updates := make(map[string]string)
	changed := make(map[string]any)

	if req.PanelURL != nil {
		v, err := validateHTTPURL(*req.PanelURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "panel_url: "+err.Error())
			return
		}
		updates["panel_url"] = v
		changed["panel_url"] = v
	}
	adminPathChanged := false
	nextAdminPath := cur.AdminPath
	if req.AdminPath != nil {
		v, err := ValidateAdminPath(*req.AdminPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if v != cur.AdminPath {
			updates[SettingAdminPathKey] = v
			changed[SettingAdminPathKey] = v
			nextAdminPath = v
			adminPathChanged = true
		}
	}
	if req.SubURL != nil {
		v, err := validateHTTPURL(*req.SubURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "sub_url: "+err.Error())
			return
		}
		updates["sub_url"] = v
		changed["sub_url"] = v
	}
	if req.SubNameTemplateDirect != nil {
		v := strings.TrimSpace(*req.SubNameTemplateDirect)
		if v == "" {
			v = subscription.DefaultNameTemplateDirect
		}
		updates[subscription.SettingNameTemplateDirect] = v
		changed["sub_name_template_direct"] = v
	}
	if req.SubNameTemplateRelay != nil {
		v := strings.TrimSpace(*req.SubNameTemplateRelay)
		if v == "" {
			v = subscription.DefaultNameTemplateRelay
		}
		updates[subscription.SettingNameTemplateRelay] = v
		changed["sub_name_template_relay"] = v
	}
	if req.SubShowPlanInfo != nil {
		updates[subscription.SettingShowPlanInfo] = strconv.FormatBool(*req.SubShowPlanInfo)
		changed["sub_show_plan_info"] = *req.SubShowPlanInfo
	}
	if req.PortalExtSourcesEnabled != nil {
		updates[extsub.SettingEnabled] = strconv.FormatBool(*req.PortalExtSourcesEnabled)
		changed["portal_ext_sources_enabled"] = *req.PortalExtSourcesEnabled
	}
	if req.PortalExtSourcesMaxSources != nil {
		if *req.PortalExtSourcesMaxSources < 1 || *req.PortalExtSourcesMaxSources > 100 {
			writeError(w, http.StatusBadRequest, "bad_request", "portal_ext_sources_max_sources must be between 1 and 100")
			return
		}
		updates[extsub.SettingMaxSources] = strconv.Itoa(*req.PortalExtSourcesMaxSources)
		changed["portal_ext_sources_max_sources"] = *req.PortalExtSourcesMaxSources
	}
	if req.PortalExtSourcesMaxNodes != nil {
		if *req.PortalExtSourcesMaxNodes < 10 || *req.PortalExtSourcesMaxNodes > 5000 {
			writeError(w, http.StatusBadRequest, "bad_request", "portal_ext_sources_max_nodes must be between 10 and 5000")
			return
		}
		updates[extsub.SettingMaxNodes] = strconv.Itoa(*req.PortalExtSourcesMaxNodes)
		changed["portal_ext_sources_max_nodes"] = *req.PortalExtSourcesMaxNodes
	}
	if req.PortalExtSourcesMaxBytes != nil {
		if *req.PortalExtSourcesMaxBytes < 65536 || *req.PortalExtSourcesMaxBytes > 10*1024*1024 {
			writeError(w, http.StatusBadRequest, "bad_request", "portal_ext_sources_max_bytes must be between 65536 and 10485760")
			return
		}
		updates[extsub.SettingMaxBytes] = strconv.Itoa(*req.PortalExtSourcesMaxBytes)
		changed["portal_ext_sources_max_bytes"] = *req.PortalExtSourcesMaxBytes
	}
	if req.PortalExtSourcesFetchTimeoutSec != nil {
		if *req.PortalExtSourcesFetchTimeoutSec < 3 || *req.PortalExtSourcesFetchTimeoutSec > 60 {
			writeError(w, http.StatusBadRequest, "bad_request", "portal_ext_sources_fetch_timeout_sec must be between 3 and 60")
			return
		}
		updates[extsub.SettingFetchTimeoutSec] = strconv.Itoa(*req.PortalExtSourcesFetchTimeoutSec)
		changed["portal_ext_sources_fetch_timeout_sec"] = *req.PortalExtSourcesFetchTimeoutSec
	}
	nextMinRefresh := cur.PortalExtSourcesMinRefreshMin
	if req.PortalExtSourcesMinRefreshMin != nil {
		if *req.PortalExtSourcesMinRefreshMin < 5 || *req.PortalExtSourcesMinRefreshMin > 1440 {
			writeError(w, http.StatusBadRequest, "bad_request", "portal_ext_sources_min_refresh_min must be between 5 and 1440")
			return
		}
		nextMinRefresh = *req.PortalExtSourcesMinRefreshMin
		updates[extsub.SettingMinRefreshMin] = strconv.Itoa(*req.PortalExtSourcesMinRefreshMin)
		changed["portal_ext_sources_min_refresh_min"] = *req.PortalExtSourcesMinRefreshMin
	}
	if req.PortalExtSourcesDefRefreshMin != nil {
		if *req.PortalExtSourcesDefRefreshMin < nextMinRefresh || *req.PortalExtSourcesDefRefreshMin > 10080 {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("portal_ext_sources_default_refresh_min must be between %d and 10080", nextMinRefresh))
			return
		}
		updates[extsub.SettingDefaultRefreshMin] = strconv.Itoa(*req.PortalExtSourcesDefRefreshMin)
		changed["portal_ext_sources_default_refresh_min"] = *req.PortalExtSourcesDefRefreshMin
	}
	nextTrustedProxies := cur.TrustedProxies
	nextTrustedProxiesAuto := cur.TrustedProxiesAuto
	nextTrustedProxiesCF := cur.TrustedProxiesCloudflare
	trustedProxiesChanged := false
	if req.TrustedProxies != nil {
		normalized := make([]string, 0, len(*req.TrustedProxies))
		for _, entry := range *req.TrustedProxies {
			entry = strings.TrimSpace(entry)
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				a, aerr := netip.ParseAddr(entry)
				if aerr != nil {
					writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid trusted_proxies CIDR %q", entry))
					return
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			normalized = append(normalized, p.Masked().String())
		}
		raw, _ := json.Marshal(normalized)
		updates["trusted_proxies"] = string(raw)
		changed["trusted_proxies"] = normalized
		nextTrustedProxies = normalized
		trustedProxiesChanged = true
	}
	if req.TrustedProxiesAuto != nil {
		updates["trusted_proxies_auto"] = strconv.FormatBool(*req.TrustedProxiesAuto)
		changed["trusted_proxies_auto"] = *req.TrustedProxiesAuto
		nextTrustedProxiesAuto = *req.TrustedProxiesAuto
		trustedProxiesChanged = true
	}
	if req.TrustedProxiesCloudflare != nil {
		updates["trusted_proxies_cloudflare"] = strconv.FormatBool(*req.TrustedProxiesCloudflare)
		changed["trusted_proxies_cloudflare"] = *req.TrustedProxiesCloudflare
		nextTrustedProxiesCF = *req.TrustedProxiesCloudflare
		trustedProxiesChanged = true
	}
	if req.CloudflareIPsInterval != nil {
		norm, ok := cfips.NormalizeInterval(*req.CloudflareIPsInterval)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_request", "cloudflare_ips_interval must be daily, weekly, or off")
			return
		}
		updates[cfips.SettingInterval] = norm
		changed["cloudflare_ips_interval"] = norm
	}
	if req.Timezone != nil {
		tz := strings.TrimSpace(*req.Timezone)
		if tz == "" || tz == "Local" {
			writeError(w, http.StatusBadRequest, "bad_request", "timezone must be a valid IANA timezone")
			return
		}
		if _, err := time.LoadLocation(tz); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid timezone %q", tz))
			return
		}
		updates["timezone"] = tz
		changed["timezone"] = tz
	}
	if req.IPGeoAutoUpdate != nil {
		if *req.IPGeoAutoUpdate {
			updates["ipgeo.auto_update"] = "true"
		} else {
			updates["ipgeo.auto_update"] = "false"
		}
		changed["ipgeo_auto_update"] = *req.IPGeoAutoUpdate
	}
	if req.TrafficHourlyKeepDays != nil {
		v := *req.TrafficHourlyKeepDays
		if v < 7 || v > 3650 {
			writeError(w, http.StatusBadRequest, "bad_request", "traffic_hourly_keep_days must be between 7 and 3650")
			return
		}
		updates[store.SettingTrafficHourlyKeepDays] = strconv.Itoa(v)
		changed["traffic_hourly_keep_days"] = v
	}
	if req.TrafficDailyKeepDays != nil {
		v := *req.TrafficDailyKeepDays
		if v < 30 || v > 3650 {
			writeError(w, http.StatusBadRequest, "bad_request", "traffic_daily_keep_days must be between 30 and 3650")
			return
		}
		updates[store.SettingTrafficDailyKeepDays] = strconv.Itoa(v)
		changed["traffic_daily_keep_days"] = v
	}
	if req.UserIPDailyKeepDays != nil {
		v := *req.UserIPDailyKeepDays
		if v < 7 || v > 3650 {
			writeError(w, http.StatusBadRequest, "bad_request", "user_ip_daily_keep_days must be between 7 and 3650")
			return
		}
		updates[store.SettingUserIPDailyKeepDays] = strconv.Itoa(v)
		changed["user_ip_daily_keep_days"] = v
	}
	if req.EventsRetentionDays != nil {
		v := *req.EventsRetentionDays
		if v < 7 || v > 3650 {
			writeError(w, http.StatusBadRequest, "bad_request", "events_retention_days must be between 7 and 3650")
			return
		}
		updates["events_retention_days"] = strconv.Itoa(v)
		changed["events_retention_days"] = v
	}
	if req.ErrorLogsAutoResolveDays != nil {
		v := *req.ErrorLogsAutoResolveDays
		if v < 0 || v > store.ErrorLogRetentionDays {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("error_logs_auto_resolve_days must be between 0 and %d (cannot exceed retention period)", store.ErrorLogRetentionDays))
			return
		}
		updates[store.SettingErrorLogAutoResolveDays] = strconv.Itoa(v)
		changed["error_logs_auto_resolve_days"] = v
	}
	if req.ConfigHistoryMaxPerObject != nil {
		v := *req.ConfigHistoryMaxPerObject
		if v < 10 || v > 1000 {
			writeError(w, http.StatusBadRequest, "bad_request", "config_history_max_per_object must be between 10 and 1000")
			return
		}
		updates[store.SettingHistoryMaxPerObject] = strconv.Itoa(v)
		changed["config_history_max_per_object"] = v
	}
	if req.ConfigHistoryMaxDays != nil {
		v := *req.ConfigHistoryMaxDays
		if v < 7 || v > 3650 {
			writeError(w, http.StatusBadRequest, "bad_request", "config_history_max_days must be between 7 and 3650")
			return
		}
		updates[store.SettingHistoryMaxDays] = strconv.Itoa(v)
		changed["config_history_max_days"] = v
	}
	if req.SubLeakWindowHours != nil {
		v := *req.SubLeakWindowHours
		if v < 1 || v > 720 {
			writeError(w, http.StatusBadRequest, "bad_request", "sub_leak_window_hours must be between 1 and 720")
			return
		}
		updates[store.SettingSubLeakWindowHours] = strconv.Itoa(v)
		changed["sub_leak_window_hours"] = v
	}
	if req.SubLeakIPThreshold != nil {
		v := *req.SubLeakIPThreshold
		if v < 1 || v > 1000 {
			writeError(w, http.StatusBadRequest, "bad_request", "sub_leak_ip_threshold must be between 1 and 1000")
			return
		}
		updates[store.SettingSubLeakIPThreshold] = strconv.Itoa(v)
		changed["sub_leak_ip_threshold"] = v
	}
	if req.SubLeakCountryThreshold != nil {
		v := *req.SubLeakCountryThreshold
		if v < 1 || v > 100 {
			writeError(w, http.StatusBadRequest, "bad_request", "sub_leak_country_threshold must be between 1 and 100")
			return
		}
		updates[store.SettingSubLeakCountryThreshold] = strconv.Itoa(v)
		changed["sub_leak_country_threshold"] = v
	}
	if req.AgentReleaseSource != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "agent_release_source has been removed; GitHub Releases is now the only supported source")
		return
	}
	if req.AgentReleaseProxy != nil {
		raw := strings.TrimSpace(*req.AgentReleaseProxy)
		if raw == "" {
			updates[releasesync.SettingReleaseProxy] = ""
			changed["agent_release_proxy"] = ""
		} else {
			pu, err := url.Parse(raw)
			if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https" && pu.Scheme != "socks5" && pu.Scheme != "socks5h") {
				writeError(w, http.StatusBadRequest, "bad_request", "agent_release_proxy must be a valid http(s) or socks5(h) proxy URL")
				return
			}
			updates[releasesync.SettingReleaseProxy] = raw
			changed["agent_release_proxy"] = pu.Redacted()
		}
	}
	accessLogKeepChanged := false
	if req.AccessLogKeepDays != nil {
		v := *req.AccessLogKeepDays
		if v < 1 || v > 90 {
			writeError(w, http.StatusBadRequest, "bad_request", "access_log_keep_days must be between 1 and 90")
			return
		}
		updates["access_log_keep_days"] = strconv.Itoa(v)
		changed["access_log_keep_days"] = v
		accessLogKeepChanged = true
	}
	if req.OnlineIPWindowSec != nil {
		v := *req.OnlineIPWindowSec
		if v < 60 || v > 3600 {
			writeError(w, http.StatusBadRequest, "bad_request", "online_ip_window_sec must be between 60 and 3600")
			return
		}
		updates[store.SettingOnlineIPWindowSec] = strconv.Itoa(v)
		changed["online_ip_window_sec"] = v
	}
	if req.MasterUpdateCheckEnabled != nil {
		updates[updatecheck.SettingEnabled] = strconv.FormatBool(*req.MasterUpdateCheckEnabled)
		changed["master_update_check_enabled"] = *req.MasterUpdateCheckEnabled
	}
	backupChanged := false
	if req.BackupEnabled != nil || req.BackupTime != nil || req.BackupKeep != nil {
		bcfg := backup.Settings{
			Enabled: cur.BackupEnabled,
			Time:    cur.BackupTime,
			Keep:    cur.BackupKeep,
		}
		if req.BackupEnabled != nil {
			bcfg.Enabled = *req.BackupEnabled
		}
		if req.BackupTime != nil {
			bcfg.Time = strings.TrimSpace(*req.BackupTime)
		}
		if req.BackupKeep != nil {
			bcfg.Keep = *req.BackupKeep
		}
		if err := bcfg.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if req.BackupEnabled != nil {
			updates[backup.SettingEnabled] = strconv.FormatBool(bcfg.Enabled)
			changed["backup_enabled"] = bcfg.Enabled
		}
		if req.BackupTime != nil {
			updates[backup.SettingTime] = bcfg.Time
			changed["backup_time"] = bcfg.Time
		}
		if req.BackupKeep != nil {
			updates[backup.SettingKeep] = strconv.Itoa(bcfg.Keep)
			changed["backup_keep"] = bcfg.Keep
		}
		backupChanged = true
	}

	spChanged, nextPortalPath, spAudit, spErr := applyStatusPageSettingsUpdate(cur, nextAdminPath, statusPageSettingsInput{
		PortalPath:         req.PortalPath,
		StatusPageEnabled:  req.StatusPageEnabled,
		StatusPageTitle:    req.StatusPageTitle,
		StatusPageSubtitle: req.StatusPageSubtitle,
		StatusPageNodes:    req.StatusPageNodes,
		StatusPageFields:   req.StatusPageFields,
	}, updates, changed)
	if spErr != "" {
		writeError(w, http.StatusBadRequest, "bad_request", spErr)
		return
	}

	accessControlModeChanged := false
	if req.AccessControlMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.AccessControlMode))
		if mode == "" {
			mode = wire.AccessControlModeStrict
		}
		if mode != wire.AccessControlModeStrict && mode != wire.AccessControlModeRemoteDNSCompat {
			writeError(w, http.StatusBadRequest, "bad_request", "access_control_mode must be 'strict' or 'remote_dns_compat'")
			return
		}
		updates[store.SettingAccessControlMode] = mode
		changed["access_control_mode"] = mode
		accessControlModeChanged = true
	}

	if req.SnellSniffEnabled != nil {
		v := strconv.FormatBool(*req.SnellSniffEnabled)
		updates[store.SettingSnellSniffEnabled] = v
		changed["snell_sniff_enabled"] = *req.SnellSniffEnabled
		accessControlModeChanged = true
	}

	if err := s.store.SetSettingsBatch(r.Context(), updates); err != nil {
		s.serverError(w, r, "handlePutSettings", err)
		return
	}
	if adminPathChanged {
		// 先按旧路径清理当前浏览器会话 Cookie，再切换到新的 admin_path 与 Cookie Path
		s.auth.ClearSessionCookie(w, r)
	}
	ver := s.nextRuntimeSettingsVersion()
	s.publishRuntimeSettings(r.Context(), ver, runtimeSettingsSnapshot{
		UpdateTrustedProxies: trustedProxiesChanged,
		TrustedProxies:       nextTrustedProxies,
		TrustedProxiesAuto:   nextTrustedProxiesAuto,
		TrustedProxiesCF:     nextTrustedProxiesCF,
		UpdateAdminPath:      adminPathChanged,
		AdminPath:            nextAdminPath,
		UpdatePortalPath:     spChanged,
		PortalPath:           nextPortalPath,
		ReloadStatusPage:     spChanged,
	})
	if backupChanged && s.backup != nil {
		s.backup.NotifySettingsChanged()
	}
	if adminPathChanged {
		// FA-B-M12：日志不得打印隐藏后台路径明文，避免落入 master.log 并经 diagnostics.zip 泄露。
		s.log.Info("admin_path updated", "admin_path", "***", "custom", nextAdminPath != "/", "request_id", RequestID(r))
		alerts.Emit(r.Context(), alerts.Event{
			Type:     alerts.EventAdminPathChanged,
			Severity: alerts.SeverityInfo,
			Subject: alerts.Subject{
				Kind: "admin",
				ID:   admin.Username,
				Name: admin.Username,
			},
			Message: fmt.Sprintf("管理员 %s 已将后台访问路径从 %s 修改为 %s", admin.Username, cur.AdminPath, nextAdminPath),
			Fields: map[string]string{
				"actor":          admin.Username,
				"old_admin_path": cur.AdminPath,
				"new_admin_path": nextAdminPath,
				"ip":             clientIPString(r),
			},
			DedupKey: fmt.Sprintf("%s:%s:%s", alerts.EventAdminPathChanged, cur.AdminPath, nextAdminPath),
		})
	}
	if spChanged {
		s.audit(r.Context(), admin.Username, "settings.status_page", "status_page", spAudit, clientIPString(r))
	}
	if accessLogKeepChanged && s.hub != nil {
		for _, nid := range s.hub.OnlineNodeIDs() {
			s.hub.NotifyConfigChanged(nid)
		}
	}
	if accessControlModeChanged {
		s.broadcastAccessRules(r.Context())
	}

	s.audit(r.Context(), admin.Username, "settings.update", "settings", changed, clientIPString(r))

	dto, err := s.loadSettingsDTO(r)
	if err != nil {
		s.serverError(w, r, "handlePutSettings", err)
		return
	}
	writeJSON(w, http.StatusOK, dto)
}

// runtimeSettingsSnapshot 描述一次设置提交需要发布到内存运行态的配置快照（R2-16）。
type runtimeSettingsSnapshot struct {
	UpdateTrustedProxies bool
	TrustedProxies       []string
	TrustedProxiesAuto   bool
	TrustedProxiesCF     bool
	UpdateAdminPath      bool
	AdminPath            string
	UpdatePortalPath     bool
	PortalPath           string
	ReloadStatusPage     bool
}

func (s *Server) nextRuntimeSettingsVersion() uint64 {
	return s.runtimeSettingsSeq.Add(1)
}

// publishRuntimeSettings 将带单调提交版本号的设置快照原子发布到运行态（R2-16）。
// 若传入版本不大于已发布版本，则拒绝覆盖并返回 false。
func (s *Server) publishRuntimeSettings(ctx context.Context, version uint64, snap runtimeSettingsSnapshot) bool {
	s.runtimeSettingsMu.Lock()
	defer s.runtimeSettingsMu.Unlock()
	if version > 0 && version <= s.runtimeSettingsVer {
		return false
	}
	if version > 0 {
		s.runtimeSettingsVer = version
	}
	if snap.UpdateTrustedProxies && s.cfg != nil {
		if err := s.cfg.UpdateTrustedProxiesConfig(snap.TrustedProxies, snap.TrustedProxiesAuto, snap.TrustedProxiesCF); err != nil {
			s.log.Error("hot-reload trusted_proxies failed", "err", err)
		}
	}
	if snap.UpdateAdminPath {
		s.SetAdminPath(snap.AdminPath)
	}
	if snap.UpdatePortalPath {
		s.SetPortalPath(snap.PortalPath)
	}
	if snap.ReloadStatusPage {
		s.initStatusPage(ctx)
	}
	return true
}

func (s *Server) readAdminPathFromStore(ctx context.Context) string {
	ap := "/"
	if s.store != nil {
		if raw, err := s.store.GetSetting(ctx, SettingAdminPathKey); err == nil && raw != "" {
			if valid, verr := ValidateAdminPath(raw); verr == nil {
				ap = valid
			}
		}
	}
	return ap
}

func (s *Server) readTrustedProxiesFromStore(ctx context.Context) ([]string, bool, bool) {
	var saved []string
	if rawTP, err := s.store.GetSetting(ctx, "trusted_proxies"); err == nil && rawTP != "" {
		_ = json.Unmarshal([]byte(rawTP), &saved)
	}
	autoEnabled := s.cfg.TrustedProxiesAuto
	if rawAuto, err := s.store.GetSetting(ctx, "trusted_proxies_auto"); err == nil && rawAuto != "" {
		autoEnabled = !strings.EqualFold(strings.TrimSpace(rawAuto), "false")
	}
	cfEnabled := s.cfg.TrustedProxiesCloudflare
	if rawCF, err := s.store.GetSetting(ctx, "trusted_proxies_cloudflare"); err == nil && rawCF != "" {
		cfEnabled = strings.EqualFold(strings.TrimSpace(rawCF), "true")
	}
	return saved, autoEnabled, cfEnabled
}

func (s *Server) handleUpdateCloudflareIPs(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	svc := s.cfips
	if svc == nil {
		svc = cfips.New(s.cfg, s.store, s.log)
	}
	updCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	actor := "admin"
	if admin.Username != "" {
		actor = admin.Username
	}
	st, err := svc.UpdateNow(updCtx, actor)
	if err != nil {
		writeError(w, http.StatusBadGateway, "cloudflare_ips_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func validateHTTPURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	for _, r := range raw {
		if r == '\'' || r == '"' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", errors.New("URL must not contain quotes, whitespace, or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("must be an http or https URL with host")
	}
	return strings.TrimRight(raw, "/"), nil
}
