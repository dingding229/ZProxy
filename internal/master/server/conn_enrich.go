package server

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var forwardConnTagRe = regexp.MustCompile(`^fwd-(\d+)(?:-(\d+))?$`)

// parseForwardConnTag 精确解析转发连接标签 `fwd-<id>` 或 `fwd-<id>-<offset>`。
func parseForwardConnTag(tag string) (forwardID int64, offset int, hasOffset bool, ok bool) {
	m := forwardConnTagRe.FindStringSubmatch(tag)
	if m == nil {
		return 0, 0, false, false
	}
	fid, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || fid <= 0 {
		return 0, 0, false, false
	}
	if m[2] != "" {
		off, err := strconv.Atoi(m[2])
		if err != nil || off < 0 {
			return 0, 0, false, false
		}
		return fid, off, true, true
	}
	return fid, 0, false, true
}

// connEnrichment 是主控在连接查询接口中附加的只读展示字段（INBSORT-E）。
// 不修改 wire.ConnInfo.UserID，不影响在线人数、IP 上限、流量计费与断开连接提交值。
type connEnrichment struct {
	IsForward      bool   `json:"is_forward,omitempty"`
	ForwardID      int64  `json:"forward_id,omitempty"`
	ForwardName    string `json:"forward_name,omitempty"`
	ForwardDeleted bool   `json:"forward_deleted,omitempty"`
	ResolvedUserID int64  `json:"resolved_user_id,omitempty"`
}

type enrichedConnDTO struct {
	wire.ConnInfo
	connEnrichment
}

// enrichConnections 批量解析连接列表里的转发标签（含多跳端口段转发反查用户）。
func (s *Server) enrichConnections(ctx context.Context, nodeIDs []int64, conns []wire.ConnInfo) []connEnrichment {
	out := make([]connEnrichment, len(conns))
	hasAnyFwd := false
	for _, c := range conns {
		if _, _, _, ok := parseForwardConnTag(c.InboundTag); ok {
			hasAnyFwd = true
			break
		}
	}
	if !hasAnyFwd {
		return out
	}

	allForwards, err := s.store.ListForwardsByFilter(ctx, 0)
	if err != nil {
		return out
	}
	fwdByID := make(map[int64]store.Forward, len(allForwards))
	for _, f := range allForwards {
		fwdByID[f.ID] = f
	}

	// 按需缓存落地入站的 rangeStart 与 port->userID 映射，避免重复查库
	type landingUserPortCache struct {
		rangeStart int
		portToUser map[int]int64
	}
	landingCache := make(map[int64]*landingUserPortCache)

	resolveLandingInboundID := func(f store.Forward) int64 {
		cur := f
		visited := map[int64]bool{cur.ID: true}
		for hop := 0; hop < 10; hop++ {
			if cur.RelayInboundID != nil && *cur.RelayInboundID > 0 {
				return *cur.RelayInboundID
			}
			if cur.RelayForwardID == nil || *cur.RelayForwardID <= 0 {
				return 0
			}
			nextID := *cur.RelayForwardID
			if visited[nextID] {
				return 0
			}
			visited[nextID] = true
			next, ok := fwdByID[nextID]
			if !ok {
				return 0
			}
			cur = next
		}
		return 0
	}

	resolveUserByOffset := func(landingInbID int64, offset int) int64 {
		if landingInbID <= 0 || offset < 0 {
			return 0
		}
		cache, loaded := landingCache[landingInbID]
		if !loaded {
			cache = &landingUserPortCache{portToUser: make(map[int]int64)}
			if inb, ierr := s.store.GetInbound(ctx, landingInbID); ierr == nil {
				var raw map[string]any
				if json.Unmarshal([]byte(inb.SettingsJSON), &raw) == nil {
					if v, ok := raw["port_range_start"].(float64); ok && v > 0 {
						cache.rangeStart = int(v)
					}
				}
				if cache.rangeStart > 0 {
					if ups, uerr := s.store.ListUserPortsByInbound(ctx, landingInbID); uerr == nil {
						for _, up := range ups {
							cache.portToUser[up.Port] = up.UserID
						}
					}
				}
			}
			landingCache[landingInbID] = cache
		}
		if cache.rangeStart <= 0 {
			return 0
		}
		return cache.portToUser[cache.rangeStart+offset]
	}

	for i, c := range conns {
		fid, offset, hasOffset, ok := parseForwardConnTag(c.InboundTag)
		if !ok {
			continue
		}
		e := connEnrichment{
			IsForward: true,
			ForwardID: fid,
		}
		fwd, exists := fwdByID[fid]
		if !exists || (i < len(nodeIDs) && nodeIDs[i] > 0 && fwd.NodeID != nodeIDs[i]) {
			e.ForwardDeleted = true
			out[i] = e
			continue
		}
		e.ForwardName = fwd.Name
		if hasOffset {
			if landingID := resolveLandingInboundID(fwd); landingID > 0 {
				e.ResolvedUserID = resolveUserByOffset(landingID, offset)
			}
		}
		out[i] = e
	}
	return out
}
