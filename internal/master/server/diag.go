package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const nodeDiagRPCTimeout = 25 * time.Second

type nodeDiagSummaryDTO struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

type nodeDiagResultDTO struct {
	NodeID     int64              `json:"node_id"`
	CheckedAt  int64              `json:"checked_at"`
	DurationMs int64              `json:"duration_ms"`
	Summary    nodeDiagSummaryDTO `json:"summary"`
	Items      []wire.DiagItem    `json:"items"`
}

type nodeDiagCache struct {
	mu       sync.RWMutex
	results  map[int64]nodeDiagResultDTO
	inFlight map[int64]bool
}

func newNodeDiagCache() *nodeDiagCache {
	return &nodeDiagCache{
		results:  make(map[int64]nodeDiagResultDTO),
		inFlight: make(map[int64]bool),
	}
}

func (c *nodeDiagCache) tryAcquire(nodeID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inFlight[nodeID] {
		return false
	}
	c.inFlight[nodeID] = true
	return true
}

func (c *nodeDiagCache) release(nodeID int64) {
	c.mu.Lock()
	delete(c.inFlight, nodeID)
	c.mu.Unlock()
}

func (c *nodeDiagCache) set(nodeID int64, res nodeDiagResultDTO) {
	c.mu.Lock()
	c.results[nodeID] = res
	c.mu.Unlock()
}

func (c *nodeDiagCache) get(nodeID int64) (nodeDiagResultDTO, bool) {
	c.mu.RLock()
	res, ok := c.results[nodeID]
	c.mu.RUnlock()
	return res, ok
}

func (c *nodeDiagCache) Delete(nodeID int64) {
	c.mu.Lock()
	delete(c.results, nodeID)
	delete(c.inFlight, nodeID)
	c.mu.Unlock()
}

func (c *nodeDiagCache) Clear() {
	c.mu.Lock()
	clear(c.results)
	clear(c.inFlight)
	c.mu.Unlock()
}

func (s *Server) registerDiagRoutes(mux *http.ServeMux) {
	if s.diagCache == nil {
		s.diagCache = newNodeDiagCache()
	}
	mux.HandleFunc("POST /api/nodes/{id}/diag", s.handleRunNodeDiag)
	mux.HandleFunc("GET /api/nodes/{id}/diag", s.handleGetNodeDiag)
}

func summarizeDiagItems(items []wire.DiagItem) nodeDiagSummaryDTO {
	var sum nodeDiagSummaryDTO
	for _, it := range items {
		switch it.Status {
		case wire.DiagStatusOK:
			sum.OK++
		case wire.DiagStatusWarn:
			sum.Warn++
		case wire.DiagStatusFail:
			sum.Fail++
		default:
			sum.Skip++
		}
	}
	return sum
}

func (s *Server) handleGetNodeDiag(w http.ResponseWriter, r *http.Request) {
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
		s.log.Error("get node for diag cache failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.diagCache != nil {
		if res, ok := s.diagCache.get(id); ok {
			writeJSON(w, http.StatusOK, map[string]any{
				"cached": true,
				"result": res,
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cached": false,
		"result": nil,
	})
}

func (s *Server) handleRunNodeDiag(w http.ResponseWriter, r *http.Request) {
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
		s.log.Error("get node for diag failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if !store.NodeHasCapability(node.CapabilitiesJSON, wire.CapDiag) {
		writeError(w, http.StatusConflict, "agent_upgrade_required", "agent does not support diag.v1; please upgrade agent first")
		return
	}
	if !s.hub.Online(id) {
		writeError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}

	var req wire.DiagRun
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Checks) > 0 {
		cleaned := make([]string, 0, len(req.Checks))
		for _, c := range req.Checks {
			if c = strings.TrimSpace(c); c != "" {
				cleaned = append(cleaned, c)
			}
		}
		req.Checks = cleaned
	}

	if s.diagCache == nil {
		s.diagCache = newNodeDiagCache()
	}
	if !s.diagCache.tryAcquire(id) {
		writeError(w, http.StatusConflict, "diag_in_progress", "a diagnostic check is already running on this node")
		return
	}
	defer s.diagCache.release(id)

	start := time.Now()
	qctx, cancel := context.WithTimeout(r.Context(), nodeDiagRPCTimeout)
	defer cancel()

	env, err := s.hub.Request(qctx, id, wire.TypeDiagRun, req)
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "diag_timeout", "node diagnostic timed out")
			return
		}
		s.log.Warn("node diag rpc failed", "node_id", id, "err", err)
		writeError(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	parsed, err := wire.DecodeData[wire.DiagRunResp](env)
	if err != nil {
		s.log.Warn("decode diag.run.resp failed", "node_id", id, "err", err)
		writeError(w, http.StatusBadGateway, "agent_error", "invalid diagnostic response from agent")
		return
	}
	if parsed.Error != "" {
		writeError(w, http.StatusBadGateway, "diag_failed", parsed.Error)
		return
	}
	items := parsed.Items
	if items == nil {
		items = []wire.DiagItem{}
	}
	sum := summarizeDiagItems(items)
	res := nodeDiagResultDTO{
		NodeID:     id,
		CheckedAt:  store.Now(),
		DurationMs: time.Since(start).Milliseconds(),
		Summary:    sum,
		Items:      items,
	}
	s.diagCache.set(id, res)

	s.audit(r.Context(), admin.Username, "node.diag", node.Name, map[string]any{
		"node_id":     id,
		"ok":          sum.OK,
		"warn":        sum.Warn,
		"fail":        sum.Fail,
		"skip":        sum.Skip,
		"duration_ms": res.DurationMs,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, res)
}
