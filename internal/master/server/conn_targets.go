package server

import (
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type connTargetKey struct {
	NodeID     int64  `json:"node_id"`
	InboundTag string `json:"inbound_tag"`
	UserID     int64  `json:"user_id"`
}

type connTargetGroup struct {
	connTargetKey
	Targets []wire.ConnTarget `json:"targets"`
}

type connTargetView struct {
	TargetScope      string            `json:"target_scope,omitempty"`
	Targets          []wire.ConnTarget `json:"targets,omitempty"`
	TargetsTruncated bool              `json:"targets_truncated,omitempty"`
	shared           *connTargetGroup
}

// Count the complete visitor snapshot BEFORE server/user filters and relay
// folding. A filter leaving one visible row must never change attribution.
func targetViews(nodeID int64, caps string, resp wire.ConnListResp) map[connTargetKey]connTargetView {
	if !store.NodeHasCapability(caps, wire.CapSnellLiveTargets) {
		return nil
	}
	counts := map[connTargetKey]int{}
	for _, c := range resp.Conns {
		if c.UserID > 0 && strings.HasPrefix(c.ID, "snell-") {
			counts[connTargetKey{nodeID, c.InboundTag, c.UserID}]++
		}
	}
	groups := map[connTargetKey][]wire.ConnTarget{}
	for _, t := range resp.Targets {
		key := connTargetKey{nodeID, t.InboundTag, t.UserID}
		if counts[key] > 0 {
			groups[key] = append(groups[key], t)
		}
	}
	out := map[connTargetKey]connTargetView{}
	for key, count := range counts {
		view := connTargetView{TargetScope: "conn", TargetsTruncated: resp.TargetsTruncated}
		if count == 1 {
			view.Targets = groups[key]
		} else {
			view.TargetScope = "user"
			if len(groups[key]) > 0 {
				view.shared = &connTargetGroup{key, groups[key]}
			}
		}
		out[key] = view
	}
	return out
}

// Emit the shared list once, and only if its group survived the filters.
func addTargetGroups(result map[string]any, views []connTargetView) {
	seen := map[connTargetKey]bool{}
	var groups []*connTargetGroup
	for _, v := range views {
		if g := v.shared; g != nil && !seen[g.connTargetKey] {
			groups = append(groups, g)
			seen[g.connTargetKey] = true
		}
	}
	if len(groups) > 0 {
		result["target_groups"] = groups
	}
}
