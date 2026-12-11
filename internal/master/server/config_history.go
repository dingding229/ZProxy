package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

// HistoryRestoreResult 描述单次配置回滚的结果。
type HistoryRestoreResult struct {
	ObjectID        string  `json:"object_id"`
	Recreated       bool    `json:"recreated"`
	AffectedNodeIDs []int64 `json:"-"`
	Message         string  `json:"message,omitempty"`
}

// HistoryRestoreError 允许各对象回滚函数返回与正常更新一致的 HTTP 状态码和错误码。
type HistoryRestoreError struct {
	Status  int
	Code    string
	Message string
}

func (e *HistoryRestoreError) Error() string {
	return e.Message
}

// HistoryTypeSpec 定义一个可纳入配置变更历史与回滚的对象类型。
// 后续新增对象类型（例如 V9C 访问规则）只需调用 s.RegisterHistoryType(...) 一行即可纳入。
type HistoryTypeSpec struct {
	Type    string                                                                                             `json:"type"`
	Label   string                                                                                             `json:"label"`
	Restore func(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) `json:"-"`
}

type historyRegistry struct {
	mu    sync.RWMutex
	specs map[string]HistoryTypeSpec
	order []string
}

func newHistoryRegistry() *historyRegistry {
	return &historyRegistry{
		specs: make(map[string]HistoryTypeSpec),
	}
}

// RegisterHistoryType 注册一个可插拔的配置历史对象类型。
func (s *Server) RegisterHistoryType(spec HistoryTypeSpec) {
	if s.historyReg == nil {
		s.historyReg = newHistoryRegistry()
	}
	spec.Type = strings.TrimSpace(spec.Type)
	if spec.Type == "" {
		return
	}
	if spec.Label == "" {
		spec.Label = spec.Type
	}
	s.historyReg.mu.Lock()
	defer s.historyReg.mu.Unlock()
	if _, exists := s.historyReg.specs[spec.Type]; !exists {
		s.historyReg.order = append(s.historyReg.order, spec.Type)
	}
	s.historyReg.specs[spec.Type] = spec
}

func (s *Server) getHistoryType(typ string) (HistoryTypeSpec, bool) {
	if s.historyReg == nil {
		return HistoryTypeSpec{}, false
	}
	s.historyReg.mu.RLock()
	defer s.historyReg.mu.RUnlock()
	spec, ok := s.historyReg.specs[typ]
	return spec, ok
}

func (s *Server) listHistoryTypes() []HistoryTypeSpec {
	if s.historyReg == nil {
		return nil
	}
	s.historyReg.mu.RLock()
	defer s.historyReg.mu.RUnlock()
	out := make([]HistoryTypeSpec, 0, len(s.historyReg.order))
	for _, k := range s.historyReg.order {
		out = append(out, s.historyReg.specs[k])
	}
	return out
}

func (s *Server) registerConfigHistoryRoutes(mux *http.ServeMux) {
	s.registerDefaultHistoryTypes()

	mux.HandleFunc("GET /api/config-history/types", s.handleListConfigHistoryTypes)
	mux.HandleFunc("GET /api/config-history", s.handleListConfigHistory)
	mux.HandleFunc("GET /api/config-history/{id}", s.handleGetConfigHistory)
	mux.HandleFunc("POST /api/config-history/{id}/rollback", s.handleRollbackConfigHistory)
}

type configHistoryDTO struct {
	ID          int64           `json:"id"`
	ObjectType  string          `json:"object_type"`
	ObjectLabel string          `json:"object_label"`
	ObjectID    string          `json:"object_id"`
	ObjectName  string          `json:"object_name"`
	Action      string          `json:"action"`
	Before      json.RawMessage `json:"before,omitempty"`
	After       json.RawMessage `json:"after,omitempty"`
	Actor       string          `json:"actor"`
	IP          string          `json:"ip"`
	RollbackOf  *int64          `json:"rollback_of,omitempty"`
	CreatedAt   int64           `json:"created_at"`
}

// JSONDiffEntry 描述字段级 JSON 差异中的单个变更项。
type JSONDiffEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"` // added | removed | changed
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

func (s *Server) toConfigHistoryDTO(h store.ConfigHistory) configHistoryDTO {
	label := h.ObjectType
	if spec, ok := s.getHistoryType(h.ObjectType); ok && spec.Label != "" {
		label = spec.Label
	}
	dto := configHistoryDTO{
		ID:          h.ID,
		ObjectType:  h.ObjectType,
		ObjectLabel: label,
		ObjectID:    h.ObjectID,
		ObjectName:  h.ObjectName,
		Action:      h.Action,
		Actor:       h.Actor,
		IP:          h.IP,
		RollbackOf:  h.RollbackOf,
		CreatedAt:   h.CreatedAt,
	}
	if strings.TrimSpace(h.BeforeJSON) != "" && json.Valid([]byte(h.BeforeJSON)) {
		dto.Before = json.RawMessage(h.BeforeJSON)
	}
	if strings.TrimSpace(h.AfterJSON) != "" && json.Valid([]byte(h.AfterJSON)) {
		dto.After = json.RawMessage(h.AfterJSON)
	}
	return dto
}

func (s *Server) handleListConfigHistoryTypes(w http.ResponseWriter, r *http.Request) {
	specs := s.listHistoryTypes()
	out := make([]map[string]any, 0, len(specs))
	for _, sp := range specs {
		out = append(out, map[string]any{
			"type":         sp.Type,
			"label":        sp.Label,
			"can_rollback": sp.Restore != nil,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"types": out})
}

func (s *Server) handleListConfigHistory(w http.ResponseWriter, r *http.Request) {
	limit, beforeID, errMsg := parseCursorPagination(r, 50)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}
	if limit > 200 {
		limit = 200
	}
	q := r.URL.Query()
	filter := store.ConfigHistoryFilter{
		ObjectType: strings.TrimSpace(q.Get("object_type")),
		ObjectID:   strings.TrimSpace(q.Get("object_id")),
		Action:     strings.TrimSpace(q.Get("action")),
		Actor:      strings.TrimSpace(q.Get("actor")),
		BeforeID:   beforeID,
		Limit:      limit + 1,
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid from timestamp")
			return
		}
		filter.From = v
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid to timestamp")
			return
		}
		filter.To = v
	}

	rows, err := s.store.ListConfigHistory(r.Context(), filter)
	if err != nil {
		s.log.Error("list config history failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	hasMore := false
	if len(rows) > limit {
		hasMore = true
		rows = rows[:limit]
	}
	items := make([]configHistoryDTO, 0, len(rows))
	for _, h := range rows {
		items = append(items, s.toConfigHistoryDTO(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":    items,
		"has_more": hasMore,
	})
}

func (s *Server) handleGetConfigHistory(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid history id")
		return
	}
	entry, err := s.store.GetConfigHistory(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "history entry not found")
			return
		}
		s.log.Error("get config history failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	diff := ComputeJSONDiff(entry.BeforeJSON, entry.AfterJSON)
	writeJSON(w, http.StatusOK, map[string]any{
		"item": s.toConfigHistoryDTO(entry),
		"diff": diff,
	})
}

func (s *Server) handleRollbackConfigHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)

	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid history id")
		return
	}
	var req struct {
		Target string `json:"target"` // before | after (default before)
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	target := strings.TrimSpace(strings.ToLower(req.Target))
	if target == "" {
		target = "before"
	}
	if target != "before" && target != "after" {
		writeError(w, http.StatusBadRequest, "bad_request", "target must be 'before' or 'after'")
		return
	}

	entry, err := s.store.GetConfigHistory(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "history entry not found")
			return
		}
		s.log.Error("get config history for rollback failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	spec, ok := s.getHistoryType(entry.ObjectType)
	if !ok || spec.Restore == nil {
		writeError(w, http.StatusBadRequest, "unsupported_object_type", fmt.Sprintf("rollback is not supported for object type %q", entry.ObjectType))
		return
	}

	var rawSnap string
	if target == "before" {
		rawSnap = strings.TrimSpace(entry.BeforeJSON)
		if rawSnap == "" || rawSnap == "null" {
			writeError(w, http.StatusBadRequest, "no_target_snapshot", "no 'before' snapshot available for this entry (e.g. creation record)")
			return
		}
	} else {
		rawSnap = strings.TrimSpace(entry.AfterJSON)
		if rawSnap == "" || rawSnap == "null" {
			writeError(w, http.StatusBadRequest, "no_target_snapshot", "no 'after' snapshot available for this entry (e.g. deletion record)")
			return
		}
	}
	if !json.Valid([]byte(rawSnap)) {
		writeError(w, http.StatusBadRequest, "invalid_snapshot", "stored snapshot is not valid JSON")
		return
	}

	rbCtx := store.WithHistoryMeta(ctx, store.HistoryMeta{
		Actor:          admin.Username,
		IP:             clientIPString(r),
		ActionOverride: store.HistoryActionRollback,
		RollbackOf:     entry.ID,
	})

	res, err := spec.Restore(rbCtx, entry.ObjectID, json.RawMessage(rawSnap))
	if err != nil {
		var rerr *HistoryRestoreError
		if errors.As(err, &rerr) {
			status := rerr.Status
			if status == 0 {
				status = http.StatusBadRequest
			}
			code := rerr.Code
			if code == "" {
				code = "rollback_failed"
			}
			writeError(w, status, code, rerr.Message)
			return
		}
		s.log.Error("rollback config history failed", "history_id", id, "object_type", entry.ObjectType, "object_id", entry.ObjectID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	if len(res.AffectedNodeIDs) > 0 {
		s.applyChange(ctx, res.AffectedNodeIDs...)
	}

	s.audit(ctx, admin.Username, "config_history.rollback", fmt.Sprintf("%s/%s", entry.ObjectType, res.ObjectID), map[string]any{
		"history_id":  entry.ID,
		"target":      target,
		"object_type": entry.ObjectType,
		"object_id":   res.ObjectID,
		"recreated":   res.Recreated,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"history_id":  entry.ID,
		"target":      target,
		"object_type": entry.ObjectType,
		"object_id":   res.ObjectID,
		"recreated":   res.Recreated,
		"message":     res.Message,
	})
}

// ComputeJSONDiff 计算两段 JSON 之间的字段级差异列表（按路径字典序排列）。
func ComputeJSONDiff(beforeRaw, afterRaw string) []JSONDiffEntry {
	var bVal, aVal any
	if trimmed := strings.TrimSpace(beforeRaw); trimmed != "" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &bVal)
	}
	if trimmed := strings.TrimSpace(afterRaw); trimmed != "" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &aVal)
	}
	entries := make([]JSONDiffEntry, 0)
	diffValues("", bVal, aVal, &entries)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	return entries
}

func diffValues(prefix string, b, a any, out *[]JSONDiffEntry) {
	if b == nil && a == nil {
		return
	}
	bMap, bIsMap := b.(map[string]any)
	aMap, aIsMap := a.(map[string]any)
	if bIsMap && aIsMap {
		keys := make(map[string]struct{}, len(bMap)+len(aMap))
		for k := range bMap {
			keys[k] = struct{}{}
		}
		for k := range aMap {
			keys[k] = struct{}{}
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			bv, bOk := bMap[k]
			av, aOk := aMap[k]
			switch {
			case !bOk:
				*out = append(*out, JSONDiffEntry{Path: p, Kind: "added", After: av})
			case !aOk:
				*out = append(*out, JSONDiffEntry{Path: p, Kind: "removed", Before: bv})
			default:
				diffValues(p, bv, av, out)
			}
		}
		return
	}
	if b == nil && aIsMap && prefix == "" {
		for k, av := range aMap {
			*out = append(*out, JSONDiffEntry{Path: k, Kind: "added", After: av})
		}
		return
	}
	if a == nil && bIsMap && prefix == "" {
		for k, bv := range bMap {
			*out = append(*out, JSONDiffEntry{Path: k, Kind: "removed", Before: bv})
		}
		return
	}
	if !reflect.DeepEqual(b, a) {
		p := prefix
		if p == "" {
			p = "$"
		}
		kind := "changed"
		if b == nil {
			kind = "added"
		} else if a == nil {
			kind = "removed"
		}
		*out = append(*out, JSONDiffEntry{
			Path:   p,
			Kind:   kind,
			Before: b,
			After:  a,
		})
	}
}

// restoreRedactedFields 将快照中的敏感字段哈希占位符替换为当前已有对象的明文值，避免回滚写回占位符。
func restoreRedactedFields(snapRaw, existingRaw json.RawMessage) (json.RawMessage, error) {
	if len(snapRaw) == 0 || string(snapRaw) == "null" {
		return snapRaw, nil
	}
	var snapVal, existVal any
	if err := json.Unmarshal(snapRaw, &snapVal); err != nil {
		return nil, err
	}
	if len(existingRaw) > 0 && string(existingRaw) != "null" {
		_ = json.Unmarshal(existingRaw, &existVal)
	}
	merged := mergeRedactedValue(snapVal, existVal)
	return json.Marshal(merged)
}

func mergeRedactedValue(snap, exist any) any {
	switch sv := snap.(type) {
	case map[string]any:
		em, _ := exist.(map[string]any)
		out := make(map[string]any, len(sv))
		for k, v := range sv {
			var ev any
			if em != nil {
				ev = em[k]
			}
			out[k] = mergeRedactedValue(v, ev)
		}
		return out
	case []any:
		ea, _ := exist.([]any)
		out := make([]any, len(sv))
		for i, v := range sv {
			var ev any
			if i < len(ea) {
				ev = ea[i]
			}
			out[i] = mergeRedactedValue(v, ev)
		}
		return out
	case string:
		if store.IsRedactedPlaceholder(sv) {
			if es, ok := exist.(string); ok {
				return es
			}
			return ""
		}
		return sv
	default:
		return snap
	}
}

// findRedactedFieldPath 检查 JSON 中是否仍存在未能恢复的敏感占位符，返回首个字段路径。
func findRedactedFieldPath(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var val any
	if err := json.Unmarshal(raw, &val); err != nil {
		return ""
	}
	return walkFindRedacted("", val)
}

func walkFindRedacted(prefix string, v any) string {
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if found := walkFindRedacted(p, tv[k]); found != "" {
				return found
			}
		}
	case []any:
		for i, elem := range tv {
			p := fmt.Sprintf("%s[%d]", prefix, i)
			if found := walkFindRedacted(p, elem); found != "" {
				return found
			}
		}
	case string:
		if store.IsRedactedPlaceholder(tv) {
			return prefix
		}
	}
	return ""
}
