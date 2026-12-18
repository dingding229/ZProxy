package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type nodeWarpStatusDTO struct {
	OutboundID   int64  `json:"outbound_id"`
	OutboundTag  string `json:"outbound_tag"`
	OutboundName string `json:"outbound_name,omitempty"`
	Status       string `json:"status"` // pending | ready | failed
	Error        string `json:"error,omitempty"`
}

type nodeDTO struct {
	ID                            int64                   `json:"id"`
	Name                          string                  `json:"name"`
	Address                       string                  `json:"address"`
	RelayAddress                  string                  `json:"relay_address"`
	EgressIPs                     string                  `json:"egress_ips"`
	CountryCode                   string                  `json:"country_code"`
	EffectiveCountryCode          string                  `json:"effective_country_code"`
	ReportedIPv4                  string                  `json:"reported_ipv4"`
	ReportedIPv6                  string                  `json:"reported_ipv6"`
	ReportedIPAt                  int64                   `json:"reported_ip_at"`
	AgentRemoteIP                 string                  `json:"agent_remote_ip"`
	Enabled                       bool                    `json:"enabled"`
	Online                        bool                    `json:"online"`
	AgentVersion                  string                  `json:"agent_version"`
	UpgradeAvailable              bool                    `json:"upgrade_available"`
	UpgradeState                  string                  `json:"upgrade_state,omitempty"`
	UpgradeTargetVersion          string                  `json:"upgrade_target_version,omitempty"`
	UpgradeID                     int64                   `json:"upgrade_id,omitempty"`
	SysInfo                       json.RawMessage         `json:"sysinfo"`
	LastSeenAt                    int64                   `json:"last_seen_at"`
	Revision                      int64                   `json:"revision"`
	AppliedRev                    int64                   `json:"applied_rev"`
	Sort                          int                     `json:"sort"`
	RouteSetID                    *int64                  `json:"route_set_id"`
	Capabilities                  []string                `json:"capabilities"`
	LocalAddrs                    []wire.LocalAddr        `json:"local_addrs"`
	LocalAddrsStale               bool                    `json:"local_addrs_stale,omitempty"`
	CreatedAt                     int64                   `json:"created_at"`
	UpdatedAt                     int64                   `json:"updated_at"`
	ForwardCount                  int                     `json:"forward_count"`
	Status                        *wire.Heartbeat         `json:"status"`
	RelaysHosted                  []forwardDTO            `json:"relays_hosted,omitempty"`
	RelaysInbound                 []forwardDTO            `json:"relays_inbound,omitempty"`
	WarpStatuses                  []nodeWarpStatusDTO     `json:"warp_statuses,omitempty"`
	Token                         string                  `json:"token,omitempty"`
	InstallCommand                string                  `json:"install_command,omitempty"`
	InstallCommandInsecure        string                  `json:"install_command_insecure,omitempty"`
	UninstallCommand              string                  `json:"uninstall_command,omitempty"`
	InstallCommandOpenWrt         string                  `json:"install_command_openwrt,omitempty"`
	InstallCommandOpenWrtInsecure string                  `json:"install_command_openwrt_insecure,omitempty"`
	UninstallCommandOpenWrt       string                  `json:"uninstall_command_openwrt,omitempty"`
	MasterURLConfigured           *bool                   `json:"master_url_configured,omitempty"`
	QuotaBytes                    int64                   `json:"quota_bytes"`
	QuotaResetDay                 int                     `json:"quota_reset_day"`
	QuotaMode                     string                  `json:"quota_mode"`
	QuotaCalibBytes               int64                   `json:"quota_calib_bytes"`
	QuotaAction                   string                  `json:"quota_action"`
	QuotaExceeded                 bool                    `json:"quota_exceeded"`
	QuotaExceededReason           string                  `json:"quota_exceeded_reason,omitempty"`
	RenewPrice                    string                  `json:"renew_price"`
	RenewAt                       int64                   `json:"renew_at"`
	Quota                         *store.NodeQuotaSummary `json:"quota,omitempty"`
	PortGuardState                string                  `json:"port_guard_state,omitempty"`
	SnellNFTMissing               bool                    `json:"snell_nft_missing,omitempty"`
	AccessControlDesiredMode      string                  `json:"access_control_desired_mode"`
	AccessControlAppliedMode      string                  `json:"access_control_applied_mode"`
	AccessControlAppliedRev       int64                   `json:"access_control_applied_rev,omitempty"`
	AccessControlEffectiveMode    string                  `json:"access_control_effective_mode"`
}

// HasSnellNFTMissingWarning 判断 Agent 上报的 ConfigResult 中是否包含缺少 nft 命令导致的 Snell 计量/审计告警（兼容新旧 Agent 文本）。
// 仅按明确的缺命令文本判断（不把 nft 自身输出的 no such file or directory 误判为未安装 nftables，DIAGFIX2-#5）。
func HasSnellNFTMissingWarning(cfgRes *wire.ConfigResult) bool {
	if cfgRes == nil || len(cfgRes.Errors) == 0 {
		return false
	}
	for _, ie := range cfgRes.Errors {
		low := strings.ToLower(ie.Error)
		isSnellNFTWarn := strings.Contains(low, "snell traffic accounting unavailable") ||
			strings.Contains(low, "snell audit nft sync failed")
		if !isSnellNFTWarn {
			continue
		}
		if strings.Contains(low, "permission denied") {
			continue
		}
		if strings.Contains(low, "nft binary not found") ||
			strings.Contains(low, "executable file not found") {
			return true
		}
	}
	return false
}

// confirmedAppliedRevision 从实时会话状态提取节点已确认生效的配置版本号（R4-M05）。
// 节点离线、未上报有效版本或最近一次 ConfigResult 明确失败时返回 (0, false)。
func confirmedAppliedRevision(st hub.NodeStatus, hasStatus bool) (int64, bool) {
	if !hasStatus || !st.Online {
		return 0, false
	}
	if st.ConfigResult != nil && !st.ConfigResult.OK {
		return 0, false
	}
	if st.ConfigResult != nil && st.ConfigResult.OK && st.ConfigResult.Revision > 0 {
		return st.ConfigResult.Revision, true
	}
	if st.Heartbeat != nil && st.Heartbeat.Revision > 0 {
		return st.Heartbeat.Revision, true
	}
	return 0, false
}

// computeNodeAccessControlState 根据全局期望与实时已应用确认证据，计算访问控制生效状态（R4-M05）。
// 缺在线确认证据、版本落后或最近应用失败时，appliedMode 返回 "unknown"。
func computeNodeAccessControlState(
	globalMode string,
	nodeRev int64,
	st hub.NodeStatus,
	hasStatus bool,
) (desiredMode string, appliedMode string, appliedRev int64) {
	desiredMode = wire.AccessControlModeStrict
	if globalMode == wire.AccessControlModeRemoteDNSCompat {
		desiredMode = wire.AccessControlModeRemoteDNSCompat
	}
	rev, confirmed := confirmedAppliedRevision(st, hasStatus)
	appliedRev = rev
	if !confirmed || (nodeRev > 0 && rev != nodeRev) {
		return desiredMode, "unknown", appliedRev
	}
	return desiredMode, desiredMode, appliedRev
}

func (s *Server) applyNodeAccessControlState(globalMode string, n store.Node, dto *nodeDTO) {
	var st hub.NodeStatus
	var hasStatus bool
	if s.hub != nil {
		st, hasStatus = s.hub.Status(n.ID)
	}
	desired, applied, appliedRev := computeNodeAccessControlState(
		globalMode, n.Revision, st, hasStatus,
	)
	dto.AccessControlDesiredMode = desired
	dto.AccessControlAppliedMode = applied
	dto.AccessControlAppliedRev = appliedRev
	dto.AccessControlEffectiveMode = applied
}

func (s *Server) toNodeDTO(ctx context.Context, n store.Node) nodeDTO {
	var warpAccs []store.WarpAccount
	var outboundNames map[int64]string
	if s.store != nil {
		if accs, err := s.store.ListWarpAccountsByNode(ctx, n.ID); err == nil && len(accs) > 0 {
			warpAccs = accs
			if obs, err := s.store.ListOutbounds(ctx); err == nil && len(obs) > 0 {
				outboundNames = make(map[int64]string, len(obs))
				for _, ob := range obs {
					outboundNames[ob.ID] = ob.Name
				}
			}
		}
	}
	dto := s.toNodeDTOWithPreload(n, warpAccs, outboundNames)
	globalACMode := wire.AccessControlModeStrict
	if s.store != nil {
		globalACMode = s.store.LoadAccessControlMode(ctx)
	}
	s.applyNodeAccessControlState(globalACMode, n, &dto)
	if s.portGuard != nil {
		if live := s.portGuard.LiveState(n.ID); live != "" {
			dto.PortGuardState = live
		}
	}
	if dto.PortGuardState == "" && s.store != nil {
		if rec, exists, err := s.store.GetNodePortGuard(ctx, n.ID); err == nil && exists {
			dto.PortGuardState = rec.LastState
		}
	}
	return dto
}

func (s *Server) toNodeDTOWithPreload(n store.Node, warpAccs []store.WarpAccount, outboundNames map[int64]string) nodeDTO {
	sysInfo := json.RawMessage(n.SysInfoJSON)
	if len(sysInfo) == 0 || !json.Valid(sysInfo) {
		sysInfo = json.RawMessage("{}")
	}
	var online bool
	var status *wire.Heartbeat
	var remoteIP string
	if st, ok := s.hub.Status(n.ID); ok {
		remoteIP = st.RemoteIP
		if st.Online {
			online = true
			status = st.Heartbeat
			if !st.LastHeartbeatAt.IsZero() {
				n.LastSeenAt = st.LastHeartbeatAt.Unix()
			}
		}
	}
	var caps []string
	if n.CapabilitiesJSON != "" {
		_ = json.Unmarshal([]byte(n.CapabilitiesJSON), &caps)
	}
	if caps == nil {
		caps = []string{}
	}
	var warpStatuses []nodeWarpStatusDTO
	if len(warpAccs) > 0 {
		warpStatuses = make([]nodeWarpStatusDTO, 0, len(warpAccs))
		for _, a := range warpAccs {
			ws := nodeWarpStatusDTO{
				OutboundID:   a.OutboundID,
				OutboundTag:  fmt.Sprintf("out-%d", a.OutboundID),
				OutboundName: outboundNames[a.OutboundID],
				Status:       a.Status,
				Error:        a.Error,
			}
			warpStatuses = append(warpStatuses, ws)
		}
	}
	localAddrs := store.ParseNodeLocalAddrs(n.LocalAddrsJSON)
	localAddrsStale := len(localAddrs) > 0 && (!online || status == nil || (!status.LocalAddrsReported && len(status.LocalAddrs) == 0))
	return nodeDTO{
		ID:                   n.ID,
		Name:                 n.Name,
		Address:              n.Address,
		RelayAddress:         n.RelayAddress,
		EgressIPs:            n.EgressIPs,
		CountryCode:          n.CountryCode,
		EffectiveCountryCode: nodeEffectiveCountryCode(s.ipgeo, n),
		ReportedIPv4:         n.ReportedIPv4,
		ReportedIPv6:         n.ReportedIPv6,
		ReportedIPAt:         n.ReportedIPAt,
		AgentRemoteIP:        remoteIP,
		Enabled:              n.Enabled,
		Online:               online,
		AgentVersion:         n.AgentVersion,
		SysInfo:              sysInfo,
		LastSeenAt:           n.LastSeenAt,
		Revision:             n.Revision,
		AppliedRev:           n.AppliedRev,
		Sort:                 n.Sort,
		RouteSetID:           n.RouteSetID,
		Capabilities:         caps,
		LocalAddrs:           localAddrs,
		LocalAddrsStale:      localAddrsStale,
		WarpStatuses:         warpStatuses,
		CreatedAt:            n.CreatedAt,
		UpdatedAt:            n.UpdatedAt,
		Status:               status,
		QuotaBytes:           n.QuotaBytes,
		QuotaResetDay:        n.QuotaResetDay,
		QuotaMode:            n.QuotaMode,
		QuotaCalibBytes:      n.QuotaCalibBytes,
		QuotaAction:          n.QuotaAction,
		QuotaExceeded:        n.QuotaExceeded,
		QuotaExceededReason:  store.QuotaExceededReason(n.QuotaExceeded, n.QuotaAction),
		RenewPrice:           n.RenewPrice,
		RenewAt:              n.RenewAt,
	}
}

func (s *Server) publicBaseURL(r *http.Request) string {
	if configured := s.configuredMasterPublicURL(r); configured != "" {
		return configured
	}
	scheme := "http"
	if s.auth.IsSecureRequest(r) {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = s.cfg.Listen
	}
	bp := s.cfg.BasePath
	if bp == "/" {
		bp = ""
	}
	return strings.TrimRight(scheme+"://"+host, "/") + bp
}

func (s *Server) masterURLConfigured(r *http.Request) bool {
	return s.configuredMasterPublicURL(r) != ""
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *Server) installCommand(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSL %s | sh -s -- --token %s", shellSingleQuote(base+"/dl/install-agent.sh"), shellSingleQuote(token))
}

func (s *Server) installCommandInsecure(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSLk %s | sh -s -- --token %s --insecure", shellSingleQuote(base+"/dl/install-agent.sh"), shellSingleQuote(token))
}

func (s *Server) uninstallCommand(r *http.Request) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("curl -fsSL %s | sh -s -- uninstall --purge", shellSingleQuote(base+"/dl/install-agent.sh"))
}

func (s *Server) installCommandOpenWrt(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("wget -O - %s | sh -s -- --token %s", shellSingleQuote(base+"/dl/install-agent.sh"), shellSingleQuote(token))
}

func (s *Server) installCommandOpenWrtInsecure(r *http.Request, token string) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("wget -O - --no-check-certificate %s | sh -s -- --token %s --insecure", shellSingleQuote(base+"/dl/install-agent.sh"), shellSingleQuote(token))
}

func (s *Server) uninstallCommandOpenWrt(r *http.Request) string {
	base := s.publicBaseURL(r)
	return fmt.Sprintf("wget -O - %s | sh -s -- uninstall --purge", shellSingleQuote(base+"/dl/install-agent.sh"))
}

func (s *Server) handleResetNodeToken(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	existing, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleResetNodeToken", err)
		return
	}

	token, err := auth.RandomToken()
	if err != nil {
		s.serverError(w, r, "handleResetNodeToken", err)
		return
	}
	tokenEnc := s.encryptNodeToken(token)
	if err := s.store.UpdateNodeToken(r.Context(), id, auth.HashToken(token), tokenEnc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleResetNodeToken", err)
		return
	}
	s.hub.Kick(id)
	s.audit(r.Context(), admin.Username, "node.reset_token", existing.Name, map[string]any{
		"node_id": id,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"token":                            token,
		"install_command":                  s.installCommand(r, token),
		"install_command_insecure":         s.installCommandInsecure(r, token),
		"uninstall_command":                s.uninstallCommand(r),
		"install_command_openwrt":          s.installCommandOpenWrt(r, token),
		"install_command_openwrt_insecure": s.installCommandOpenWrtInsecure(r, token),
		"uninstall_command_openwrt":        s.uninstallCommandOpenWrt(r),
		"master_url_configured":            s.masterURLConfigured(r),
	})
}

func (s *Server) handleNodeStatus(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleNodeStatus", err)
		return
	}
	st, _ := s.hub.Status(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"online":        st.Online,
		"heartbeat":     st.Heartbeat,
		"config_result": st.ConfigResult,
	})
}

func parseMetricsMinutes(r *http.Request) (int, bool) {
	minutes := 60
	if raw := r.URL.Query().Get("minutes"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return 0, false
		}
		if v > 60 {
			v = 60
		}
		minutes = v
	}
	return minutes, true
}

func (s *Server) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleNodeMetrics", err)
		return
	}
	minutes, ok := parseMetricsMinutes(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid minutes")
		return
	}
	pts := s.hub.Metrics(id, minutes)
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": id,
		"minutes": minutes,
		"points":  pts,
	})
}

// handleBatchNodeMetrics 批量返回多个节点的最近心跳指标（WEB-08）。
// 路由：GET /api/nodes/metrics?ids=1,2,3&minutes=60（省略 ids 时返回全部节点）。
func (s *Server) handleBatchNodeMetrics(w http.ResponseWriter, r *http.Request) {
	minutes, ok := parseMetricsMinutes(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid minutes")
		return
	}

	var targetIDs []int64
	rawIDs := strings.TrimSpace(r.URL.Query().Get("ids"))
	if rawIDs != "" {
		parts := strings.Split(rawIDs, ",")
		if len(parts) > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "at most 200 node ids allowed")
			return
		}
		seen := make(map[int64]bool, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			v, err := strconv.ParseInt(p, 10, 64)
			if err != nil || v <= 0 {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid node id in ids")
				return
			}
			if !seen[v] {
				seen[v] = true
				targetIDs = append(targetIDs, v)
			}
		}
	} else {
		nodes, err := s.store.ListNodes(r.Context())
		if err != nil {
			s.serverError(w, r, "handleBatchNodeMetrics", err)
			return
		}
		targetIDs = make([]int64, 0, len(nodes))
		for _, n := range nodes {
			targetIDs = append(targetIDs, n.ID)
		}
	}

	metricsByID := make(map[string]map[string]any, len(targetIDs))
	for _, id := range targetIDs {
		pts := s.hub.Metrics(id, minutes)
		metricsByID[strconv.FormatInt(id, 10)] = map[string]any{
			"node_id": id,
			"minutes": minutes,
			"points":  pts,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"minutes": minutes,
		"metrics": metricsByID,
	})
}

// handleReorderNodes 批量调整全部服务器节点的展示顺序（NODESORT）。
// 路由：PUT /api/nodes/reorder，请求体 {"ids": [3, 1, 2]}。
// 不改 revision / applied_rev，不下发配置给 Agent，不写逐节点变更历史；顺序有变化时写一条 node.reorder 审计日志。
func (s *Server) handleReorderNodes(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "ids is required")
		return
	}
	seen := make(map[int64]struct{}, len(req.IDs))
	for _, id := range req.IDs {
		if id <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "ids must contain positive integers")
			return
		}
		if _, dup := seen[id]; dup {
			writeError(w, http.StatusBadRequest, "bad_request", "ids must not contain duplicates")
			return
		}
		seen[id] = struct{}{}
	}

	updated, err := s.store.ReorderNodes(r.Context(), req.IDs)
	if err != nil {
		if errors.Is(err, store.ErrInvalidNodeOrder) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node ids")
			return
		}
		if errors.Is(err, store.ErrNodeListChanged) {
			writeError(w, http.StatusConflict, "conflict", "服务器列表已变化，请刷新后重新排序")
			return
		}
		s.serverError(w, r, "handleReorderNodes", err)
		return
	}
	if updated > 0 {
		s.audit(r.Context(), admin.Username, "node.reorder", "batch", map[string]any{
			"count": len(req.IDs),
		}, clientIPString(r))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"updated": updated,
	})
}

func (s *Server) handleResyncNode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleResyncNode", err)
		return
	}
	if !s.hub.Online(id) {
		writeError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}

	s.store.InvalidateSettingsCache()
	s.applyChange(r.Context(), id)
	s.audit(r.Context(), admin.Username, "node.resync", node.Name, map[string]any{
		"node_id": id,
	}, clientIPString(r))

	rev := node.Revision + 1
	if updated, err := s.store.GetNode(r.Context(), id); err == nil {
		rev = updated.Revision
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"revision": rev,
	})
}

func parseIDParam(r *http.Request, name string) (int64, error) {
	raw := r.PathValue(name)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

func (s *Server) encryptNodeToken(token string) string {
	if token == "" || len(s.nodeTokenKey) == 0 {
		return ""
	}
	enc, err := auth.EncryptSecret(s.nodeTokenKey, []byte(token))
	if err != nil {
		s.log.Warn("encrypt node token failed", "err", err)
		return ""
	}
	return enc
}

func (s *Server) decryptNodeToken(enc string) string {
	if enc == "" || len(s.nodeTokenKey) == 0 {
		return ""
	}
	plain, err := auth.DecryptSecret(s.nodeTokenKey, enc)
	if err != nil {
		s.log.Warn("decrypt node token failed", "err", err)
		return ""
	}
	return string(plain)
}

// isValidNodeAddress 校验节点地址是否为合法 RFC 1123 主机名（允许单标签，如 Docker 服务名）、IPv4 或 IPv6。
func isValidNodeAddress(addr string) bool {
	return store.IsValidNodeAddress(addr)
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
