package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func (s *Server) authenticateAgentNode(r *http.Request) (store.Node, bool) {
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(rawAuth) < 8 || !strings.EqualFold(rawAuth[:7], "Bearer ") {
		return store.Node{}, false
	}
	tok := strings.TrimSpace(rawAuth[7:])
	if tok == "" || s.store == nil {
		return store.Node{}, false
	}
	gotHash := auth.HashToken(tok)
	node, err := s.store.GetNodeByTokenHash(r.Context(), gotHash)
	if err != nil {
		return store.Node{}, false
	}
	if subtle.ConstantTimeCompare([]byte(node.TokenHash), []byte(gotHash)) != 1 || !node.Enabled {
		return store.Node{}, false
	}
	return node, true
}

func (s *Server) restoreIPListFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.IPListSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_snapshot",
			Message: "invalid ip_list snapshot",
		}
	}
	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}
	snap.ID = id
	restored, err := s.store.RestoreIPListSnapshot(ctx, snap)
	if err != nil {
		return HistoryRestoreResult{}, err
	}
	if s.ipList != nil {
		// M8：URL 回滚使用 EnqueueRefreshNoDrop 跳过 90% 骤降保护，避免合法回滚被卡死。
		if restored.Kind == store.IPListKindURL {
			s.ipList.EnqueueRefreshNoDrop(restored.ID)
		} else {
			s.ipList.EnqueueRefresh(restored.ID)
		}
		s.ipList.SchedulePushAll()
	}
	return HistoryRestoreResult{
		ObjectID: strconv.FormatInt(restored.ID, 10),
	}, nil
}
