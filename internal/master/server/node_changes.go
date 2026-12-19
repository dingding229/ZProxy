package server

import (
	"context"
)

func (s *Server) applyChange(ctx context.Context, nodeIDs ...int64) {
	allIDs := append([]int64(nil), nodeIDs...)
	if relayNodes, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, nodeIDs); err == nil && len(relayNodes) > 0 {
		allIDs = append(allIDs, relayNodes...)
	}
	bumped, err := s.store.BumpNodesRevision(ctx, allIDs)
	if err != nil {
		s.log.Warn("bump nodes revision failed", "node_ids", allIDs, "err", err)
	}
	for _, id := range bumped {
		s.hub.NotifyConfigChanged(id)
	}
}

// notifyBumpedNodes 用于受影响落地节点已在 store 写事务内递增 revision 后的收尾（R2-26）：
// 仅通知已 bump 的节点，避免重复 bump；仅对未包含在内的关联中转节点单独递增 revision 并通知。
func (s *Server) notifyBumpedNodes(ctx context.Context, bumpedNodeIDs ...int64) {
	if len(bumpedNodeIDs) == 0 {
		return
	}
	seen := make(map[int64]struct{}, len(bumpedNodeIDs))
	alreadyBumped := make([]int64, 0, len(bumpedNodeIDs))
	for _, id := range bumpedNodeIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		alreadyBumped = append(alreadyBumped, id)
	}
	if len(alreadyBumped) == 0 {
		return
	}
	var extraRelays []int64
	if relayNodes, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, alreadyBumped); err == nil && len(relayNodes) > 0 {
		for _, rid := range relayNodes {
			if rid <= 0 {
				continue
			}
			if _, ok := seen[rid]; ok {
				continue
			}
			seen[rid] = struct{}{}
			extraRelays = append(extraRelays, rid)
		}
	}
	if len(extraRelays) > 0 {
		bumpedRelays, err := s.store.BumpNodesRevision(ctx, extraRelays)
		if err != nil {
			s.log.Warn("bump relay nodes revision failed", "node_ids", extraRelays, "err", err)
		}
		if s.hub != nil {
			for _, id := range bumpedRelays {
				s.hub.NotifyConfigChanged(id)
			}
		}
	}
	if s.hub != nil {
		for _, id := range alreadyBumped {
			s.hub.NotifyConfigChanged(id)
		}
	}
}
