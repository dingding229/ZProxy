package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"zproxy/internal/master/mod/ipcontrol"
	"zproxy/internal/master/store"
)

// WithIPBlockNow 注入 IP 屏蔽管理器的时钟（供单元测试使用）。
func WithIPBlockNow(fn func() time.Time) Option {
	return func(s *Server) {
		if fn != nil {
			s.ipBlockNow = fn
		}
	}
}

// WithIPBlockDebounce 注入推送合并延迟（供单元测试缩短等待时间）。
func WithIPBlockDebounce(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.ipBlockDebounce = d
		}
	}
}

// restoreIPBlockFromHistory 供 V9D 配置变更历史回滚调用。
func (s *Server) restoreIPBlockFromHistory(ctx context.Context, _ string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.IPBlockSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid ip_block snapshot"}
	}
	pfx, norm, err := store.NormalizeIPBlockPrefix(snap.Prefix)
	if err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_prefix", Message: err.Error()}
	}
	allNodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return HistoryRestoreResult{}, err
	}
	settings := s.store.LoadIPBlockSettings(ctx)
	protected := s.ipBlock.BuildProtectedPrefixes(ctx, settings, store.IPControlNodes(allNodes))
	if label, isProt := ipcontrol.FindProtectedConflict(pfx, protected); isProt {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusConflict,
			Code:    "protected_ip",
			Message: fmt.Sprintf("命中保护地址：%s", label),
		}
	}

	// 过滤掉已删除的节点，保持显式 all_nodes 语义不变
	validNodeSet := make(map[int64]struct{}, len(allNodes))
	for _, n := range allNodes {
		validNodeSet[n.ID] = struct{}{}
	}
	var validIDs []int64
	if !snap.AllNodes {
		for _, nid := range snap.NodeIDs {
			if _, ok := validNodeSet[nid]; ok {
				validIDs = append(validIDs, nid)
			}
		}
	}
	src := snap.Source
	if src != store.IPBlockSourceAuto {
		src = store.IPBlockSourceManual
	}

	prev, prevErr := s.store.GetIPBlockByPrefix(ctx, norm)
	saved, created, _, err := s.store.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:    norm,
		Remark:    snap.Remark,
		Source:    src,
		Reason:    snap.Reason,
		AllNodes:  snap.AllNodes,
		NodeIDs:   validIDs,
		Enabled:   snap.Enabled,
		ExpiresAt: snap.ExpiresAt,
		CreatedBy: "rollback",
	}, false)
	if err != nil {
		return HistoryRestoreResult{}, err
	}
	if prevErr == nil {
		s.ipHTTP().NotifyIPBlockAffected(prev, saved)
	} else {
		s.ipHTTP().NotifyIPBlockAffected(saved)
	}
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(saved.ID, 10),
		Recreated: created,
	}, nil
}
