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
	sourceInfo
	Draining       bool   `json:"draining,omitempty"`
	IsForward      bool   `json:"is_forward,omitempty"`
	ForwardID      int64  `json:"forward_id,omitempty"`
	ForwardName    string `json:"forward_name,omitempty"`
	ForwardDeleted bool   `json:"forward_deleted,omitempty"`
	ResolvedUserID int64  `json:"resolved_user_id,omitempty"`
}

type enrichedConnDTO struct {
	connTargetView
	wire.ConnInfo
	connEnrichment
}

// resolveForwardLandingInboundID 沿多跳转发链查找最终落地入站 ID（供连接列表与拓扑共用）。
func resolveForwardLandingInboundID(f store.Forward, fwdByID map[int64]store.Forward) int64 {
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

// inboundPortRangeStart 提取端口范围类入站的起始端口（优先走 store.InboundPortRange，兜底解析 settings_json）。
func inboundPortRangeStart(inb store.Inbound) int {
	if s, _, ok := store.InboundPortRange(inb.Protocol, inb.SettingsJSON); ok && s > 0 {
		return s
	}
	var raw map[string]any
	if json.Unmarshal([]byte(inb.SettingsJSON), &raw) == nil {
		if v, ok := raw["port_range_start"].(float64); ok && v > 0 {
			return int(v)
		}
	}
	return 0
}

// resolveUserIDByForwardOffset 根据落地入站起始端口、端口→用户映射与转发 offset 反查用户 ID。
func resolveUserIDByForwardOffset(rangeStart int, portToUser map[int]int64, offset int) int64 {
	if rangeStart <= 0 || offset < 0 || len(portToUser) == 0 {
		return 0
	}
	return portToUser[rangeStart+offset]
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

	resolveUserByOffset := func(landingInbID int64, offset int) int64 {
		if landingInbID <= 0 || offset < 0 {
			return 0
		}
		cache, loaded := landingCache[landingInbID]
		if !loaded {
			cache = &landingUserPortCache{portToUser: make(map[int]int64)}
			if inb, ierr := s.store.GetInbound(ctx, landingInbID); ierr == nil {
				cache.rangeStart = inboundPortRangeStart(inb)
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
		return resolveUserIDByForwardOffset(cache.rangeStart, cache.portToUser, offset)
	}

	for i, c := range conns {
		var nid int64
		if i < len(nodeIDs) {
			nid = nodeIDs[i]
		}
		out[i] = enrichConn(nid, c, fwdByID, resolveUserByOffset)
	}
	return out
}

func enrichConn(nodeID int64, c wire.ConnInfo, fwdByID map[int64]store.Forward, resolveUserByOffset func(int64, int) int64) connEnrichment {
	fid, offset, hasOffset, ok := parseForwardConnTag(c.InboundTag)
	if !ok {
		return connEnrichment{}
	}
	e := connEnrichment{
		IsForward: true,
		ForwardID: fid,
	}
	fwd, exists := fwdByID[fid]
	if !exists || (nodeID > 0 && fwd.NodeID != nodeID) {
		e.ForwardDeleted = true
		return e
	}
	e.ForwardName = fwd.Name
	if hasOffset {
		if landingID := resolveForwardLandingInboundID(fwd, fwdByID); landingID > 0 {
			e.ResolvedUserID = resolveUserByOffset(landingID, offset)
		}
	}
	return e
}
