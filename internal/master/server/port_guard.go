package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	maxPortGuardPorts    = 200
	maxPortGuardSSHPorts = 32
)

func (s *Server) registerPortGuardRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/nodes/{id}/port-guard", s.handleGetNodePortGuard)
	mux.HandleFunc("POST /api/nodes/{id}/port-guard/scan", s.handleScanNodePortGuard)
	mux.HandleFunc("PUT /api/nodes/{id}/port-guard", s.handlePutNodePortGuard)
	mux.HandleFunc("POST /api/nodes/{id}/port-guard/confirm", s.handleConfirmNodePortGuard)
	mux.HandleFunc("POST /api/nodes/{id}/port-guard/rollback", s.handleRollbackNodePortGuard)
}

type portGuardStatusDTO struct {
	State          string                  `json:"state"`
	Reason         string                  `json:"reason"`
	ActiveRevision int64                   `json:"active_revision"`
	DeadlineAt     int64                   `json:"deadline_at"`
	DeadlineIn     int                     `json:"deadline_in"`
	Effective      bool                    `json:"effective"`
	SSHPorts       []int                   `json:"ssh_ports"`
	Allowed        []wire.PortGuardAllowed `json:"allowed"`
	ReportedAt     int64                   `json:"reported_at"`
}

type portGuardDropDTO struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	IP      string `json:"ip"`
	Count   int64  `json:"count"`
	LastAt  int64  `json:"last_at"`
	Country string `json:"country,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
}

type portGuardGetResponse struct {
	Supported bool                  `json:"supported"`
	Online    bool                  `json:"online"`
	Config    store.PortGuardConfig `json:"config"`
	Revision  int64                 `json:"revision"`
	Status    portGuardStatusDTO    `json:"status"`
	Drops     []portGuardDropDTO    `json:"drops"`
}

func (s *Server) buildPortGuardResponse(ctx context.Context, node store.Node) (portGuardGetResponse, error) {
	rec, _, err := s.store.GetNodePortGuard(ctx, node.ID)
	if err != nil {
		return portGuardGetResponse{}, err
	}
	var online bool
	if st, ok := s.hub.Status(node.ID); ok && st.Online {
		online = true
	}
	supported := nodeHasCapability(node.CapabilitiesJSON, wire.CapPortGuard)

	nowUnix := s.portGuard.now().Unix()
	var fallbackActiveRev int64
	if rec.ConfirmedConfig.Enabled {
		fallbackActiveRev = rec.ConfirmedRevision
	}
	status := portGuardStatusDTO{
		State:          rec.LastState,
		Reason:         rec.LastReason,
		ActiveRevision: fallbackActiveRev,
		SSHPorts:       []int{},
		Allowed:        []wire.PortGuardAllowed{},
	}
	if status.State == "" {
		status.State = store.PortGuardStateOff
	}
	if live := s.portGuard.getLiveCopy(node.ID); live != nil {
		status.State = live.State
		if live.Reason != "" {
			status.Reason = live.Reason
		}
		status.ActiveRevision = live.ActiveRevision
		status.DeadlineAt = live.DeadlineAt
		status.SSHPorts = live.SSHPorts
		status.Allowed = live.Allowed
		status.ReportedAt = live.ReportedAt
		// 若待确认已超过主控截止时间但 Agent 尚未回报，界面直接展示 reverted
		if status.State == store.PortGuardStatePending && status.DeadlineAt > 0 {
			if rem := status.DeadlineAt - nowUnix; rem <= 0 {
				status.State = store.PortGuardStateReverted
				status.DeadlineAt = 0
				status.DeadlineIn = 0
				if status.Reason == "" {
					status.Reason = "确认超时，已自动恢复"
				}
			} else {
				status.DeadlineIn = int(rem)
			}
		}
	} else if status.State == store.PortGuardStatePending {
		// 主控重启后 live 为空且 DB 为 pending：超过确认窗口后视为已恢复，等待 Agent 首次上报纠正
		csec := int64(s.portGuard.confirmSec())
		if rec.UpdatedAt > 0 && nowUnix < rec.UpdatedAt+csec {
			status.DeadlineAt = rec.UpdatedAt + csec
			status.DeadlineIn = int(status.DeadlineAt - nowUnix)
		} else {
			status.State = store.PortGuardStateReverted
			status.DeadlineAt = 0
			status.DeadlineIn = 0
			if status.Reason == "" {
				status.Reason = "确认超时，已自动恢复"
			}
		}
	}

	switch status.State {
	case store.PortGuardStateActive, store.PortGuardStatePending:
		status.Effective = true
	case store.PortGuardStateReverted:
		status.Effective = status.ActiveRevision > 0
	default:
		status.Effective = false
	}

	rawDrops, derr := s.store.ListNodePortGuardDrops(ctx, node.ID, 20)
	if derr != nil {
		s.log.Warn("list port_guard drops failed", "node_id", node.ID, "err", derr)
		rawDrops = nil
	}
	drops := make([]portGuardDropDTO, 0, len(rawDrops))
	var ipList []string
	for _, d := range rawDrops {
		drops = append(drops, portGuardDropDTO{
			Proto:  d.Proto,
			Port:   d.Port,
			IP:     d.IP,
			Count:  d.Count,
			LastAt: d.LastAt,
		})
		ipList = append(ipList, d.IP)
	}
	if len(ipList) > 0 && s.ipgeo != nil {
		if geoMap, gerr := s.ipgeo.LookupBatch(ipList); gerr == nil {
			for i := range drops {
				if g, ok := geoMap[drops[i].IP]; ok {
					if g.CountryCode != "" {
						drops[i].Country = g.CountryCode
					} else if g.Country != "" {
						drops[i].Country = g.Country
					}
					if g.ASN > 0 {
						drops[i].ASN = g.ASN
					}
				}
			}
		}
	}

	return portGuardGetResponse{
		Supported: supported,
		Online:    online,
		Config:    rec.Config,
		Revision:  rec.Revision,
		Status:    status,
		Drops:     drops,
	}, nil
}

func (s *Server) handleGetNodePortGuard(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "节点不存在")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询节点失败", "handleGetNodePortGuard", err)
		return
	}
	resp, err := s.buildPortGuardResponse(r.Context(), node)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询端口防护状态失败", "handleGetNodePortGuard", err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) ensureNodePortGuardReady(ctx context.Context, nodeID int64) (store.Node, int, string, string) {
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.Node{}, http.StatusNotFound, "not_found", "节点不存在"
		}
		return store.Node{}, http.StatusInternalServerError, "internal_error", "查询节点失败"
	}
	st, ok := s.hub.Status(nodeID)
	if !ok || !st.Online {
		return store.Node{}, http.StatusConflict, "node_offline", "节点当前离线，无法操作端口防护"
	}
	if !nodeHasCapability(node.CapabilitiesJSON, wire.CapPortGuard) {
		return store.Node{}, http.StatusConflict, "unsupported", "节点 Agent 版本不支持端口防护，请先升级 Agent"
	}
	return node, 0, "", ""
}

func (s *Server) handleScanNodePortGuard(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, stCode, code, msg := s.ensureNodePortGuardReady(r.Context(), nodeID); stCode != 0 {
		writeError(w, stCode, code, msg)
		return
	}

	qctx, cancel := context.WithTimeout(r.Context(), portGuardScanTimeout)
	defer cancel()

	env, err := s.hub.Request(qctx, nodeID, wire.TypePortGuardScan, wire.PortGuardScan{})
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "节点已离线")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			writeError(w, http.StatusGatewayTimeout, "timeout", "等待节点扫描端口超时")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "scan_failed", "扫描请求失败", "handleScanNodePortGuard", err, "node_id", nodeID)
		return
	}
	if env.Type == wire.TypeError {
		e, derr := wire.DecodeData[wire.Error](env)
		agentErr := derr
		msg := e.Message
		if agentErr == nil {
			if msg == "" {
				msg = "节点返回扫描错误"
			}
			agentErr = fmt.Errorf("agent error (%s): %s", e.Code, msg)
		} else if msg == "" {
			msg = "节点返回扫描错误"
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", msg, "handleScanNodePortGuard", agentErr, "node_id", nodeID)
		return
	}
	resp, err := wire.DecodeData[wire.PortGuardScanResp](env)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "invalid_response", "解析扫描结果失败", "handleScanNodePortGuard", err)
		return
	}
	if resp.SSHPorts == nil {
		resp.SSHPorts = []int{}
	}
	if resp.Listeners == nil {
		resp.Listeners = []wire.PortGuardListener{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func validatePortGuardCIDR(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("来源 CIDR 不能为空白项（留空数组即表示任意来源）")
	}
	if strings.Contains(trimmed, "/") {
		pfx, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return "", fmt.Errorf("来源 CIDR 格式无效（%s）", trimmed)
		}
		addr := pfx.Addr()
		bits := pfx.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return "", fmt.Errorf("来源 CIDR 格式无效（%s）", trimmed)
			}
			pfx = netip.PrefixFrom(addr.Unmap(), bits-96)
		}
		pfx = pfx.Masked()
		if pfx.Bits() == 0 {
			return "", errors.New("来源 CIDR 不允许 0.0.0.0/0 或 ::/0，留空即表示任意来源")
		}
		return pfx.String(), nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", fmt.Errorf("来源 IP/CIDR 格式无效（%s）", trimmed)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

func validatePortGuardConfig(in store.PortGuardConfig) (store.PortGuardConfig, error) {
	if len(in.Ports) > maxPortGuardPorts {
		return store.PortGuardConfig{}, fmt.Errorf("自定义放行端口最多 %d 条", maxPortGuardPorts)
	}
	outPorts := make([]wire.PortGuardPort, 0, len(in.Ports))
	for i, p := range in.Ports {
		proto := strings.ToLower(strings.TrimSpace(p.Proto))
		if proto != "tcp" && proto != "udp" {
			return store.PortGuardConfig{}, fmt.Errorf("第 %d 条规则协议无效（仅支持 tcp 或 udp）", i+1)
		}
		if p.Port < 1 || p.Port > 65535 {
			return store.PortGuardConfig{}, fmt.Errorf("第 %d 条规则端口须在 1–65535 之间", i+1)
		}
		end := p.End
		if end != 0 {
			if end < p.Port || end > 65535 {
				return store.PortGuardConfig{}, fmt.Errorf("第 %d 条规则端口范围无效（%d–%d）", i+1, p.Port, end)
			}
			if end == p.Port {
				end = 0
			}
		}
		var normCIDRs []string
		if len(p.CIDRs) > 0 {
			seen := make(map[string]struct{}, len(p.CIDRs))
			normCIDRs = make([]string, 0, len(p.CIDRs))
			for _, rawC := range p.CIDRs {
				norm, err := validatePortGuardCIDR(rawC)
				if err != nil {
					return store.PortGuardConfig{}, fmt.Errorf("第 %d 条规则：%w", i+1, err)
				}
				if _, dup := seen[norm]; dup {
					continue
				}
				seen[norm] = struct{}{}
				normCIDRs = append(normCIDRs, norm)
			}
			sort.Strings(normCIDRs)
		}
		outPorts = append(outPorts, wire.PortGuardPort{
			Proto: proto,
			Port:  p.Port,
			End:   end,
			CIDRs: normCIDRs,
		})
	}

	if len(in.SSHPorts) > maxPortGuardSSHPorts {
		return store.PortGuardConfig{}, fmt.Errorf("手动 SSH 端口最多 %d 个", maxPortGuardSSHPorts)
	}
	seenSSH := make(map[int]struct{}, len(in.SSHPorts))
	outSSH := make([]int, 0, len(in.SSHPorts))
	for _, sp := range in.SSHPorts {
		if sp < 1 || sp > 65535 {
			return store.PortGuardConfig{}, fmt.Errorf("SSH 端口无效（%d）", sp)
		}
		if _, dup := seenSSH[sp]; dup {
			continue
		}
		seenSSH[sp] = struct{}{}
		outSSH = append(outSSH, sp)
	}
	sort.Ints(outSSH)

	return store.PortGuardConfig{
		Enabled:  in.Enabled,
		Ports:    outPorts,
		SSHPorts: outSSH,
	}, nil
}

func (s *Server) handlePutNodePortGuard(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	var req store.PortGuardConfig
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	cfg, err := validatePortGuardConfig(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	ctx := r.Context()
	var (
		node       store.Node
		nodeOnline bool
		stCode     int
		code, msg  string
	)
	if cfg.Enabled {
		node, stCode, code, msg = s.ensureNodePortGuardReady(ctx, nodeID)
		if stCode != 0 {
			writeError(w, stCode, code, msg)
			return
		}
		nodeOnline = true
	} else {
		// 关闭端口防护属纯放宽：节点离线也允许先登记关闭，重连后由主控自动补发关闭指令
		n, nerr := s.store.GetNode(ctx, nodeID)
		if nerr != nil {
			if errors.Is(nerr, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "节点不存在")
				return
			}
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询节点失败", "handlePutNodePortGuard", nerr)
			return
		}
		if !nodeHasCapability(n.CapabilitiesJSON, wire.CapPortGuard) {
			writeError(w, http.StatusConflict, "unsupported", "节点 Agent 版本不支持端口防护，请先升级 Agent")
			return
		}
		node = n
	}

	mu := s.portGuard.nodeLock(nodeID)
	mu.Lock()
	// FA-B-M15：在持有 nodeLock 之后再读取节点在线态，消除与 HandleReport 重连同步的 TOCTOU 竞态。
	if !cfg.Enabled && s.hub != nil {
		if st, ok := s.hub.Status(nodeID); ok && st.Online {
			nodeOnline = true
		}
	}

	rec, _, err := s.store.GetNodePortGuard(ctx, nodeID)
	if err != nil {
		mu.Unlock()
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "读取端口防护状态失败", "handlePutNodePortGuard", err)
		return
	}

	nowUnix := s.portGuard.now().Unix()
	confirmSec := s.portGuard.confirmSec()
	live := s.portGuard.getLiveCopy(nodeID)
	isPending := false
	if live != nil && live.State == store.PortGuardStatePending && (live.DeadlineAt == 0 || nowUnix < live.DeadlineAt) {
		isPending = true
	} else if live == nil && rec.LastState == store.PortGuardStatePending && rec.UpdatedAt > 0 && nowUnix < rec.UpdatedAt+int64(confirmSec) {
		isPending = true
	}
	if isPending && cfg.Enabled {
		mu.Unlock()
		writeError(w, http.StatusConflict, "pending", "当前有待确认的端口防护变更，请先确认或恢复后再修改")
		return
	}

	origRec := rec
	origLive := live

	nextRev := s.portGuard.nextRevisionLocked(rec, nodeID)
	rec.Config = cfg
	rec.Enabled = cfg.Enabled
	rec.Revision = nextRev
	rec.UpdatedAt = nowUnix

	apply := wire.PortGuardApply{
		Revision:   nextRev,
		Enabled:    cfg.Enabled,
		ConfirmSec: confirmSec,
		Ports:      cfg.Ports,
		SSHPorts:   cfg.SSHPorts,
	}

	if !cfg.Enabled {
		// 关闭属纯放宽，直接生效，不进 pending
		apply.Confirmed = true
		rec.ConfirmedRevision = nextRev
		rec.ConfirmedConfig = cfg
		rec.LastState = store.PortGuardStateOff
		if nodeOnline {
			rec.LastReason = ""
		} else {
			rec.LastReason = "节点离线，待重连后自动关闭"
		}
	} else {
		apply.Confirmed = false
		rec.LastState = store.PortGuardStatePending
		rec.LastReason = ""
	}

	if err := s.store.SaveNodePortGuard(ctx, rec); err != nil {
		mu.Unlock()
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "保存端口防护配置失败", "handlePutNodePortGuard", err)
		return
	}

	s.portGuard.mu.Lock()
	var prevAllowed []wire.PortGuardAllowed
	var prevSSH []int
	if old := s.portGuard.live[nodeID]; old != nil {
		prevAllowed = old.Allowed
		prevSSH = old.SSHPorts
	}
	if !cfg.Enabled {
		s.portGuard.live[nodeID] = &portGuardLiveStatus{
			State:          store.PortGuardStateOff,
			Reason:         rec.LastReason,
			Revision:       nextRev,
			ActiveRevision: 0,
			SSHPorts:       prevSSH,
			Allowed:        []wire.PortGuardAllowed{},
			ReportedAt:     nowUnix,
		}
	} else {
		var activeRev int64
		if rec.ConfirmedConfig.Enabled {
			activeRev = rec.ConfirmedRevision
		}
		s.portGuard.live[nodeID] = &portGuardLiveStatus{
			State:          store.PortGuardStatePending,
			Revision:       nextRev,
			ActiveRevision: activeRev,
			DeadlineAt:     nowUnix + int64(confirmSec),
			SSHPorts:       prevSSH,
			Allowed:        prevAllowed,
			ReportedAt:     nowUnix,
		}
	}
	s.portGuard.mu.Unlock()

	var applyWaiter *portGuardApplyWaiter
	if cfg.Enabled {
		applyWaiter = s.portGuard.registerApplyWaiter(nodeID, nextRev)
	}

	var sendErr error
	if nodeOnline || !cfg.Enabled {
		sendErr = s.hub.Send(nodeID, wire.TypePortGuardApply, apply)
	}
	if sendErr != nil {
		if applyWaiter != nil {
			s.portGuard.unregisterApplyWaiter(nodeID, applyWaiter)
		}
		if cfg.Enabled {
			// 开启/修改下发失败：还原草稿、DB 记录与内存态，避免主控状态与节点脱节
			if rerr := s.store.SaveNodePortGuard(ctx, origRec); rerr != nil {
				s.log.Warn("restore node_port_guard after send failure failed", "node_id", nodeID, "err", rerr)
			}
			s.portGuard.mu.Lock()
			if origLive != nil {
				s.portGuard.live[nodeID] = origLive
			} else {
				delete(s.portGuard.live, nodeID)
			}
			s.portGuard.mu.Unlock()
			mu.Unlock()
			writeError(w, http.StatusConflict, "node_offline", "下发到节点失败，节点可能已离线")
			return
		}
		// 关闭指令发送失败（刚断线）：保留已登记的关闭状态，待重连后自动补发关闭
		rec.LastReason = "节点离线，待重连后自动关闭"
		if serr := s.store.SaveNodePortGuard(ctx, rec); serr != nil {
			s.log.Warn("save offline portguard disabled state failed", "node_id", nodeID, "err", serr)
		}
		s.portGuard.mu.Lock()
		if st := s.portGuard.live[nodeID]; st != nil {
			st.Reason = rec.LastReason
		}
		s.portGuard.mu.Unlock()
	}
	mu.Unlock()

	// 开启/编辑时短暂等待 Agent 首次上报该 revision 的状态（纯放宽会立即回 active，收紧回 pending，异常回 error）
	if applyWaiter != nil {
		defer s.portGuard.unregisterApplyWaiter(nodeID, applyWaiter)
		waitDur := s.portGuard.applyWaitTimeout
		if waitDur > 0 {
			timer := time.NewTimer(waitDur)
			select {
			case <-applyWaiter.ch:
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
		}
	}

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "port_guard.update", strconv.FormatInt(nodeID, 10), map[string]any{
		"node_name":   node.Name,
		"enabled":     cfg.Enabled,
		"revision":    nextRev,
		"ports_count": len(cfg.Ports),
		"ssh_ports":   cfg.SSHPorts,
	}, clientIPString(r))

	resp, err := s.buildPortGuardResponse(ctx, node)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "读取端口防护状态失败", "handlePutNodePortGuard", err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleConfirmNodePortGuard(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	var req struct {
		Revision int64 `json:"revision"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Revision <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "缺少有效的 revision")
		return
	}

	ctx := r.Context()
	node, stCode, code, msg := s.ensureNodePortGuardReady(ctx, nodeID)
	if stCode != 0 {
		writeError(w, stCode, code, msg)
		return
	}

	mu := s.portGuard.nodeLock(nodeID)
	mu.Lock()
	rec, _, err := s.store.GetNodePortGuard(ctx, nodeID)
	if err != nil {
		mu.Unlock()
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "读取端口防护状态失败", "handleConfirmNodePortGuard", err)
		return
	}

	nowUnix := s.portGuard.now().Unix()
	live := s.portGuard.getLiveCopy(nodeID)
	curState := rec.LastState
	if live != nil {
		curState = live.State
		if curState == store.PortGuardStatePending && live.DeadlineAt > 0 && nowUnix >= live.DeadlineAt {
			curState = store.PortGuardStateReverted
		}
	} else if curState == store.PortGuardStatePending && (rec.UpdatedAt == 0 || nowUnix >= rec.UpdatedAt+int64(s.portGuard.confirmSec())) {
		curState = store.PortGuardStateReverted
	}
	if curState != store.PortGuardStatePending || rec.Revision != req.Revision {
		mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending", "当前没有匹配该版本的待确认变更（可能已超时恢复或已确认）")
		return
	}

	waiter := s.portGuard.registerConfirmWaiter(nodeID, req.Revision)
	apply := wire.PortGuardApply{
		Revision:  rec.Revision,
		Enabled:   rec.Config.Enabled,
		Confirmed: true,
		Ports:     rec.Config.Ports,
		SSHPorts:  rec.Config.SSHPorts,
	}
	sendErr := s.hub.Send(nodeID, wire.TypePortGuardApply, apply)
	mu.Unlock()

	defer s.portGuard.unregisterConfirmWaiter(nodeID, waiter)

	if sendErr != nil {
		writeError(w, http.StatusConflict, "node_offline", "下发确认指令失败，节点可能已离线")
		return
	}

	waitDur := s.portGuard.confirmTimeout
	if waitDur <= 0 {
		waitDur = portGuardConfirmWaitMax
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case outcome := <-waiter.ch:
		if outcome.state != store.PortGuardStateActive {
			reason := outcome.reason
			if reason == "" {
				reason = "节点未能确认生效（状态：" + outcome.state + "）"
			}
			writeError(w, http.StatusConflict, outcome.state, reason)
			return
		}
	case <-timer.C:
		writeError(w, http.StatusGatewayTimeout, "timeout", "等待节点回报确认生效超时（10 秒）")
		return
	case <-ctx.Done():
		writeError(w, http.StatusGatewayTimeout, "timeout", "请求已取消")
		return
	}

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "port_guard.confirm", strconv.FormatInt(nodeID, 10), map[string]any{
		"node_name": node.Name,
		"revision":  req.Revision,
	}, clientIPString(r))

	resp, err := s.buildPortGuardResponse(ctx, node)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "读取端口防护状态失败", "handleConfirmNodePortGuard", err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRollbackNodePortGuard(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	var req struct {
		Revision int64 `json:"revision"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Revision <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "缺少有效的 revision")
		return
	}

	ctx := r.Context()
	node, stCode, code, msg := s.ensureNodePortGuardReady(ctx, nodeID)
	if stCode != 0 {
		writeError(w, stCode, code, msg)
		return
	}

	mu := s.portGuard.nodeLock(nodeID)
	mu.Lock()
	rec, _, err := s.store.GetNodePortGuard(ctx, nodeID)
	if err != nil {
		mu.Unlock()
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "读取端口防护状态失败", "handleRollbackNodePortGuard", err)
		return
	}

	nowUnix := s.portGuard.now().Unix()
	live := s.portGuard.getLiveCopy(nodeID)
	curState := rec.LastState
	if live != nil {
		curState = live.State
		if curState == store.PortGuardStatePending && live.DeadlineAt > 0 && nowUnix >= live.DeadlineAt {
			curState = store.PortGuardStateReverted
		}
	} else if curState == store.PortGuardStatePending && (rec.UpdatedAt == 0 || nowUnix >= rec.UpdatedAt+int64(s.portGuard.confirmSec())) {
		curState = store.PortGuardStateReverted
	}
	if curState != store.PortGuardStatePending || rec.Revision != req.Revision {
		mu.Unlock()
		writeError(w, http.StatusConflict, "not_pending", "当前没有匹配该版本的待确认变更，无法执行恢复")
		return
	}

	origRec := rec
	origLive := live

	prevCfg := rec.ConfirmedConfig
	if rec.ConfirmedRevision == 0 {
		prevCfg = store.PortGuardConfig{Enabled: false, Ports: []wire.PortGuardPort{}, SSHPorts: []int{}}
	}
	nextRev := s.portGuard.nextRevisionLocked(rec, nodeID)

	rec.Revision = nextRev
	rec.Config = prevCfg
	rec.Enabled = prevCfg.Enabled
	rec.ConfirmedRevision = nextRev
	rec.ConfirmedConfig = prevCfg
	if prevCfg.Enabled {
		rec.LastState = store.PortGuardStateActive
	} else {
		rec.LastState = store.PortGuardStateOff
	}
	rec.LastReason = "已手动恢复上一份已确认配置"
	rec.UpdatedAt = nowUnix

	if err := s.store.SaveNodePortGuard(ctx, rec); err != nil {
		mu.Unlock()
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "保存回滚状态失败", "handleRollbackNodePortGuard", err)
		return
	}

	s.portGuard.mu.Lock()
	var activeRev int64
	if prevCfg.Enabled {
		activeRev = nextRev
	}
	s.portGuard.live[nodeID] = &portGuardLiveStatus{
		State:          rec.LastState,
		Reason:         rec.LastReason,
		Revision:       nextRev,
		ActiveRevision: activeRev,
		SSHPorts:       []int{},
		Allowed:        []wire.PortGuardAllowed{},
		ReportedAt:     nowUnix,
	}
	s.portGuard.mu.Unlock()

	apply := wire.PortGuardApply{
		Revision:  nextRev,
		Enabled:   prevCfg.Enabled,
		Confirmed: true,
		Ports:     prevCfg.Ports,
		SSHPorts:  prevCfg.SSHPorts,
	}
	sendErr := s.hub.Send(nodeID, wire.TypePortGuardApply, apply)
	if sendErr != nil {
		if rerr := s.store.SaveNodePortGuard(ctx, origRec); rerr != nil {
			s.log.Warn("restore node_port_guard after rollback send failure failed", "node_id", nodeID, "err", rerr)
		}
		s.portGuard.mu.Lock()
		if origLive != nil {
			s.portGuard.live[nodeID] = origLive
		} else {
			delete(s.portGuard.live, nodeID)
		}
		s.portGuard.mu.Unlock()
		mu.Unlock()
		writeError(w, http.StatusConflict, "node_offline", "下发恢复指令失败，节点可能已离线")
		return
	}
	mu.Unlock()

	s.portGuard.notifyConfirmWaiters(nodeID, req.Revision, store.PortGuardStateReverted, rec.LastReason)

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "port_guard.rollback", strconv.FormatInt(nodeID, 10), map[string]any{
		"node_name":    node.Name,
		"revision":     nextRev,
		"prev_enabled": prevCfg.Enabled,
	}, clientIPString(r))

	resp, err := s.buildPortGuardResponse(ctx, node)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "读取端口防护状态失败", "handleRollbackNodePortGuard", err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
