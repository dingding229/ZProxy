package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	realityProbeRequestTimeout = 30 * time.Second
	realityProbeMaxTargets     = 32
	probeMatrixWindowSec       = 15 * 60
)

type realityCandidate struct {
	Target   string `json:"target"`
	Domain   string `json:"domain"`
	Category string `json:"category"`
}

// realityCandidatesBuiltIn 内置常用 REALITY 伪装候选域名（支持 TLS 1.3 + H2 + X25519）。
// 来源：ZProxy 人工整理自常见大型跨国网站与 CDN 入口；整理日期：2026-12-06。
const (
	realityCandidatesSource    = "ZProxy built-in curated list (common TLS 1.3 + H2 + X25519 sites)"
	realityCandidatesUpdatedAt = "2026-12-06"
)

var realityCandidatesBuiltIn = []realityCandidate{
	{Target: "www.microsoft.com:443", Domain: "www.microsoft.com", Category: "Tech"},
	{Target: "www.apple.com:443", Domain: "www.apple.com", Category: "Tech"},
	{Target: "www.icloud.com:443", Domain: "www.icloud.com", Category: "Tech"},
	{Target: "itunes.apple.com:443", Domain: "itunes.apple.com", Category: "Tech"},
	{Target: "swdist.apple.com:443", Domain: "swdist.apple.com", Category: "Tech"},
	{Target: "www.amazon.com:443", Domain: "www.amazon.com", Category: "Cloud"},
	{Target: "aws.amazon.com:443", Domain: "aws.amazon.com", Category: "Cloud"},
	{Target: "d1.awsstatic.com:443", Domain: "d1.awsstatic.com", Category: "Cloud"},
	{Target: "www.cloudflare.com:443", Domain: "www.cloudflare.com", Category: "CDN"},
	{Target: "cdnjs.cloudflare.com:443", Domain: "cdnjs.cloudflare.com", Category: "CDN"},
	{Target: "www.bing.com:443", Domain: "www.bing.com", Category: "Search"},
	{Target: "login.microsoftonline.com:443", Domain: "login.microsoftonline.com", Category: "Enterprise"},
	{Target: "learn.microsoft.com:443", Domain: "learn.microsoft.com", Category: "Developer"},
	{Target: "github.com:443", Domain: "github.com", Category: "Developer"},
	{Target: "api.github.com:443", Domain: "api.github.com", Category: "Developer"},
	{Target: "www.npmjs.com:443", Domain: "www.npmjs.com", Category: "Developer"},
	{Target: "pypi.org:443", Domain: "pypi.org", Category: "Developer"},
	{Target: "hub.docker.com:443", Domain: "hub.docker.com", Category: "Developer"},
	{Target: "www.debian.org:443", Domain: "www.debian.org", Category: "Linux"},
	{Target: "www.ubuntu.com:443", Domain: "www.ubuntu.com", Category: "Linux"},
	{Target: "www.mozilla.org:443", Domain: "www.mozilla.org", Category: "Tech"},
	{Target: "addons.mozilla.org:443", Domain: "addons.mozilla.org", Category: "Tech"},
	{Target: "www.samsung.com:443", Domain: "www.samsung.com", Category: "Hardware"},
	{Target: "www.intel.com:443", Domain: "www.intel.com", Category: "Hardware"},
	{Target: "www.nvidia.com:443", Domain: "www.nvidia.com", Category: "Hardware"},
	{Target: "www.amd.com:443", Domain: "www.amd.com", Category: "Hardware"},
	{Target: "www.cisco.com:443", Domain: "www.cisco.com", Category: "Enterprise"},
	{Target: "www.oracle.com:443", Domain: "www.oracle.com", Category: "Enterprise"},
	{Target: "www.sony.com:443", Domain: "www.sony.com", Category: "Media"},
	{Target: "www.yahoo.com:443", Domain: "www.yahoo.com", Category: "Media"},
}

func (s *Server) registerProbeRoutes(mux *http.ServeMux) {
	// E5: REALITY 伪装目标检测
	mux.HandleFunc("POST /api/nodes/{id}/probe/reality", s.handleProbeReality)
	mux.HandleFunc("GET /api/probe/reality-candidates", s.handleRealityCandidates)

	// E6: 节点周期延迟探测
	mux.HandleFunc("GET /api/probe-targets", s.handleListProbeTargets)
	mux.HandleFunc("POST /api/probe-targets", s.handleCreateProbeTarget)
	mux.HandleFunc("PUT /api/probe-targets/{id}", s.handleUpdateProbeTarget)
	mux.HandleFunc("DELETE /api/probe-targets/{id}", s.handleDeleteProbeTarget)
	mux.HandleFunc("GET /api/probe-settings", s.handleGetProbeSettings)
	mux.HandleFunc("PUT /api/probe-settings", s.handlePutProbeSettings)
	mux.HandleFunc("GET /api/nodes/{id}/probes", s.handleNodeProbes)
	mux.HandleFunc("GET /api/probe-matrix", s.handleProbeMatrix)
}

func (s *Server) tryAcquireNodeProbe(nodeID int64) bool {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if s.probeInFlight == nil {
		s.probeInFlight = make(map[int64]bool)
	}
	if s.probeInFlight[nodeID] {
		return false
	}
	s.probeInFlight[nodeID] = true
	return true
}

func (s *Server) releaseNodeProbe(nodeID int64) {
	s.probeMu.Lock()
	delete(s.probeInFlight, nodeID)
	s.probeMu.Unlock()
}

// applyChangeAll 递增全部节点的 revision 并通知所有在线节点重新下发配置。
func (s *Server) applyChangeAll(ctx context.Context) {
	if err := s.store.BumpAllNodesRevision(ctx); err != nil {
		s.log.Warn("bump all nodes revision failed", "err", err)
		return
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.log.Warn("list nodes for config notify failed", "err", err)
		return
	}
	for _, n := range nodes {
		s.hub.NotifyConfigChanged(n.ID)
	}
}

// ---------- E5: REALITY 伪装目标检测 ----------

func (s *Server) handleRealityCandidates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"source":     realityCandidatesSource,
		"updated_at": realityCandidatesUpdatedAt,
		"candidates": realityCandidatesBuiltIn,
	})
}

func (s *Server) handleProbeReality(w http.ResponseWriter, r *http.Request) {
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
		s.log.Error("get node for reality probe failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Targets    []string `json:"targets"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Targets) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "targets must not be empty")
		return
	}
	if len(req.Targets) > realityProbeMaxTargets {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("at most %d targets allowed", realityProbeMaxTargets))
		return
	}
	targets := make([]string, 0, len(req.Targets))
	for _, raw := range req.Targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "target must not be empty")
			return
		}
		targets = append(targets, t)
	}
	timeoutSec := req.TimeoutSec
	if timeoutSec < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid timeout_sec")
		return
	}
	if timeoutSec == 0 || timeoutSec > 25 {
		timeoutSec = 20
	}

	if !s.hub.Online(id) {
		writeError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}
	if !s.tryAcquireNodeProbe(id) {
		writeError(w, http.StatusTooManyRequests, "probe_in_progress", "a probe is already running on this node")
		return
	}
	defer s.releaseNodeProbe(id)

	pctx, cancel := context.WithTimeout(r.Context(), realityProbeRequestTimeout)
	defer cancel()

	env, err := s.hub.Request(pctx, id, wire.TypeProbeRun, wire.ProbeRun{
		Kind:       wire.ProbeKindRealityDest,
		Targets:    targets,
		TimeoutSec: timeoutSec,
	})
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "timeout", "probe request timed out")
			return
		}
		s.log.Warn("reality probe request failed", "node_id", id, "err", err)
		writeError(w, http.StatusBadGateway, "probe_failed", "probe request failed")
		return
	}
	if env.Type == wire.TypeError {
		e, _ := wire.DecodeData[wire.Error](env)
		writeError(w, http.StatusBadGateway, "agent_error", e.Message)
		return
	}
	resp, err := wire.DecodeData[wire.ProbeRunResp](env)
	if err != nil {
		s.log.Error("decode probe.run.resp failed", "node_id", id, "err", err)
		writeError(w, http.StatusBadGateway, "bad_agent_response", "invalid agent response")
		return
	}
	if resp.Reality == nil {
		resp.Reality = []wire.RealityCheck{}
	}

	suitableCount := 0
	for _, item := range resp.Reality {
		if item.Suitable {
			suitableCount++
		}
	}
	s.audit(r.Context(), admin.Username, "probe.reality", node.Name, map[string]any{
		"node_id":        id,
		"targets_count":  len(targets),
		"suitable_count": suitableCount,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, resp)
}

// ---------- E6: 周期延迟探测目标与设置 ----------

type probeTargetDTO struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	NodeID    *int64 `json:"node_id"`
	NodeName  string `json:"node_name,omitempty"`
	Addr      string `json:"addr"`
	Port      int    `json:"port"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
}

func toProbeTargetDTO(t store.ProbeTarget, nodeNames map[int64]string) probeTargetDTO {
	dto := probeTargetDTO{
		ID:        t.ID,
		Name:      t.Name,
		Kind:      t.Kind,
		NodeID:    t.NodeID,
		Addr:      t.Addr,
		Enabled:   t.Enabled,
		CreatedAt: t.CreatedAt,
	}
	if t.NodeID != nil {
		dto.NodeName = nodeNames[*t.NodeID]
	}
	if _, portStr, err := net.SplitHostPort(t.Addr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			dto.Port = p
		}
	}
	return dto
}

func (s *Server) resolveProbeTargetInput(ctx context.Context, kind string, nodeID *int64, addr string, port int) (resolvedNodeID *int64, resolvedAddr string, errMsg string, status int) {
	switch kind {
	case store.ProbeKindNode:
		if nodeID == nil || *nodeID <= 0 {
			return nil, "", "node_id is required when kind=node", http.StatusBadRequest
		}
		targetNode, err := s.store.GetNode(ctx, *nodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, "", "target node not found", http.StatusNotFound
			}
			return nil, "", "internal server error", http.StatusInternalServerError
		}
		if strings.TrimSpace(targetNode.Address) == "" {
			return nil, "", "target node has empty address", http.StatusBadRequest
		}
		p := port
		if p == 0 && addr != "" {
			if _, pStr, err := net.SplitHostPort(addr); err == nil {
				p, _ = strconv.Atoi(pStr)
			} else if pv, err := strconv.Atoi(strings.TrimSpace(addr)); err == nil {
				p = pv
			}
		}
		if p < 1 || p > 65535 {
			return nil, "", "port must be between 1 and 65535", http.StatusBadRequest
		}
		nid := *nodeID
		return &nid, net.JoinHostPort(targetNode.Address, strconv.Itoa(p)), "", 0

	case store.ProbeKindCustom:
		if nodeID != nil && *nodeID != 0 {
			return nil, "", "node_id must not be set when kind=custom", http.StatusBadRequest
		}
		addr = strings.TrimSpace(addr)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil || strings.TrimSpace(host) == "" {
			return nil, "", "addr must be host:port", http.StatusBadRequest
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, "", "addr port must be between 1 and 65535", http.StatusBadRequest
		}
		return nil, net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(p)), "", 0

	default:
		return nil, "", "kind must be 'node' or 'custom'", http.StatusBadRequest
	}
}

func (s *Server) handleListProbeTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.store.ListProbeTargets(r.Context())
	if err != nil {
		s.log.Error("list probe targets failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	nodes, _ := s.store.ListNodes(r.Context())
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	out := make([]probeTargetDTO, 0, len(targets))
	for _, t := range targets {
		out = append(out, toProbeTargetDTO(t, nodeNames))
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

func (s *Server) handleCreateProbeTarget(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		NodeID  *int64 `json:"node_id"`
		Addr    string `json:"addr"`
		Port    int    `json:"port"`
		Enabled *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Kind = strings.TrimSpace(req.Kind)
	if req.Name == "" || len(req.Name) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required (1-128 chars)")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	resolvedNodeID, resolvedAddr, errMsg, status := s.resolveProbeTargetInput(r.Context(), req.Kind, req.NodeID, req.Addr, req.Port)
	if status != 0 {
		code := "bad_request"
		if status == http.StatusNotFound {
			code = "not_found"
		} else if status == http.StatusInternalServerError {
			code = "internal_error"
		}
		writeError(w, status, code, errMsg)
		return
	}

	if enabled {
		curEnabled, err := s.store.ListEnabledProbeTargets(r.Context())
		if err != nil {
			s.log.Error("count enabled probe targets failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if len(curEnabled) >= store.MaxProbeTargets {
			writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("at most %d enabled probe targets allowed", store.MaxProbeTargets))
			return
		}
	}

	created, err := s.store.CreateProbeTarget(r.Context(), req.Name, req.Kind, resolvedNodeID, resolvedAddr, enabled)
	if err != nil {
		s.log.Error("create probe target failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.create", created.Name, map[string]any{
		"target_id": created.ID,
		"kind":      created.Kind,
		"node_id":   created.NodeID,
		"addr":      created.Addr,
		"enabled":   created.Enabled,
	}, clientIPString(r))

	nodeNames := map[int64]string{}
	if created.NodeID != nil {
		if n, err := s.store.GetNode(r.Context(), *created.NodeID); err == nil {
			nodeNames[n.ID] = n.Name
		}
	}
	writeJSON(w, http.StatusCreated, toProbeTargetDTO(created, nodeNames))
}

func (s *Server) handleUpdateProbeTarget(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid probe target id")
		return
	}
	existing, err := s.store.GetProbeTarget(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("get probe target for update failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name    *string `json:"name"`
		Kind    *string `json:"kind"`
		NodeID  *int64  `json:"node_id"`
		Addr    *string `json:"addr"`
		Port    *int    `json:"port"`
		Enabled *bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" || len(name) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required (1-128 chars)")
		return
	}
	kind := existing.Kind
	if req.Kind != nil {
		kind = strings.TrimSpace(*req.Kind)
	}
	nodeID := existing.NodeID
	if req.NodeID != nil {
		v := *req.NodeID
		if v == 0 {
			nodeID = nil
		} else {
			nodeID = &v
		}
	}
	if kind == store.ProbeKindCustom {
		nodeID = nil
	}
	addr := existing.Addr
	if req.Addr != nil {
		addr = strings.TrimSpace(*req.Addr)
	}
	port := 0
	if req.Port != nil {
		port = *req.Port
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	resolvedNodeID, resolvedAddr, errMsg, status := s.resolveProbeTargetInput(r.Context(), kind, nodeID, addr, port)
	if status != 0 {
		code := "bad_request"
		if status == http.StatusNotFound {
			code = "not_found"
		} else if status == http.StatusInternalServerError {
			code = "internal_error"
		}
		writeError(w, status, code, errMsg)
		return
	}

	if enabled && !existing.Enabled {
		curEnabled, err := s.store.ListEnabledProbeTargets(r.Context())
		if err != nil {
			s.log.Error("count enabled probe targets failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if len(curEnabled) >= store.MaxProbeTargets {
			writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("at most %d enabled probe targets allowed", store.MaxProbeTargets))
			return
		}
	}

	updated, err := s.store.UpdateProbeTarget(r.Context(), id, name, kind, resolvedNodeID, resolvedAddr, enabled)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("update probe target failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.update", updated.Name, map[string]any{
		"target_id": updated.ID,
		"kind":      updated.Kind,
		"node_id":   updated.NodeID,
		"addr":      updated.Addr,
		"enabled":   updated.Enabled,
	}, clientIPString(r))

	nodeNames := map[int64]string{}
	if updated.NodeID != nil {
		if n, err := s.store.GetNode(r.Context(), *updated.NodeID); err == nil {
			nodeNames[n.ID] = n.Name
		}
	}
	writeJSON(w, http.StatusOK, toProbeTargetDTO(updated, nodeNames))
}

func (s *Server) handleDeleteProbeTarget(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid probe target id")
		return
	}
	existing, err := s.store.GetProbeTarget(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("get probe target for delete failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.DeleteProbeTarget(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "probe target not found")
			return
		}
		s.log.Error("delete probe target failed", "target_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_target.delete", existing.Name, map[string]any{
		"target_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetProbeSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.store.GetProbeSettings(r.Context())
	if err != nil {
		s.log.Error("get probe settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handlePutProbeSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		IntervalSec *int `json:"interval_sec"`
		Count       *int `json:"count"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	cfg, err := s.store.GetProbeSettings(r.Context())
	if err != nil {
		s.log.Error("load probe settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if req.IntervalSec != nil {
		cfg.IntervalSec = *req.IntervalSec
	}
	if req.Count != nil {
		cfg.Count = *req.Count
	}
	if cfg.IntervalSec < store.MinProbeIntervalSec || cfg.IntervalSec > store.MaxProbeIntervalSec {
		writeError(w, http.StatusBadRequest, "bad_request",
			fmt.Sprintf("interval_sec must be between %d and %d", store.MinProbeIntervalSec, store.MaxProbeIntervalSec))
		return
	}
	if cfg.Count < store.MinProbeCount || cfg.Count > store.MaxProbeCount {
		writeError(w, http.StatusBadRequest, "bad_request",
			fmt.Sprintf("count must be between %d and %d", store.MinProbeCount, store.MaxProbeCount))
		return
	}
	if err := s.store.SaveProbeSettings(r.Context(), cfg); err != nil {
		s.log.Error("save probe settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChangeAll(r.Context())
	s.audit(r.Context(), admin.Username, "probe_settings.update", "probe_settings", map[string]any{
		"interval_sec": cfg.IntervalSec,
		"count":        cfg.Count,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, cfg)
}

// ---------- E6: 曲线查询与矩阵查询 ----------

func (s *Server) handleNodeProbes(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), nodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for probes query failed", "node_id", nodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	q := r.URL.Query()
	var targetID int64
	if raw := q.Get("target_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid target_id")
			return
		}
		targetID = v
	}

	now := store.Now()
	to := now
	if raw := q.Get("to"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid to timestamp")
			return
		}
		to = v
	}
	from := to - 3600
	if raw := q.Get("from"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid from timestamp")
			return
		}
		from = v
	}
	if from > to {
		writeError(w, http.StatusBadRequest, "bad_request", "from must be <= to")
		return
	}
	const maxProbeQuerySpanSec = 31 * 86400
	if to-from > maxProbeQuerySpanSec {
		writeError(w, http.StatusBadRequest, "bad_request", "time span must be at most 31 days")
		return
	}

	points, aggregated, err := s.store.QueryNodeProbes(r.Context(), nodeID, targetID, from, to)
	if err != nil {
		s.log.Error("query node probes failed", "node_id", nodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	granularity := "raw"
	if aggregated {
		granularity = "hour"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":     nodeID,
		"target_id":   targetID,
		"from":        from,
		"to":          to,
		"granularity": granularity,
		"points":      points,
	})
}

func (s *Server) handleProbeMatrix(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	since := store.Now() - probeMatrixWindowSec

	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.log.Error("probe matrix list nodes failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	targets, err := s.store.ListProbeTargets(ctx)
	if err != nil {
		s.log.Error("probe matrix list targets failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	cells, err := s.store.QueryProbeMatrix(ctx, since)
	if err != nil {
		s.log.Error("probe matrix query failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	nodeNames := make(map[int64]string, len(nodes))
	type matrixNode struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Online bool   `json:"online"`
	}
	mNodes := make([]matrixNode, 0, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
		mNodes = append(mNodes, matrixNode{
			ID:     n.ID,
			Name:   n.Name,
			Online: s.hub.Online(n.ID),
		})
	}
	mTargets := make([]probeTargetDTO, 0, len(targets))
	for _, t := range targets {
		mTargets = append(mTargets, toProbeTargetDTO(t, nodeNames))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"window_sec": probeMatrixWindowSec,
		"nodes":      mNodes,
		"targets":    mTargets,
		"cells":      cells,
	})
}
