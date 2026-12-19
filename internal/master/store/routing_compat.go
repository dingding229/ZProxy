package store

import (
	"context"
	"database/sql"

	"zproxy/internal/master/mod/routing"
)

func (s *Store) RoutingNode(ctx context.Context, id int64) (routing.Node, error) {
	n, err := s.GetNode(ctx, id)
	return routing.Node{ID: n.ID, Name: n.Name, CapabilitiesJSON: n.CapabilitiesJSON}, err
}
func (s *Store) RoutingNodes(ctx context.Context) ([]routing.Node, error) {
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]routing.Node, len(nodes))
	for i, n := range nodes {
		out[i] = routing.Node{ID: n.ID, Name: n.Name, CapabilitiesJSON: n.CapabilitiesJSON}
	}
	return out, nil
}
func (s *Store) RoutingInboundNode(ctx context.Context, id int64) (int64, error) {
	i, err := s.GetInbound(ctx, id)
	return i.NodeID, err
}
func (s *Store) CheckRoutingUser(ctx context.Context, id int64) error {
	_, err := s.GetUser(ctx, id)
	return err
}

func (s *Store) RoutingRepository() *routing.Repository {
	if s == nil {
		return nil
	}
	return &routing.Repository{Database: s.Database, Now: func() int64 { return Now() }, RecordHistory: func(ctx context.Context, tx *sql.Tx, change routing.HistoryChange) (int64, error) {
		return RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput(change))
	}, Reader: s, SetSettingsBatch: s.SetSettingsBatch,
		OutboundSnapshot: func(o routing.Outbound) any { return makeOutboundSnapshot(o) },
		SetSnapshot:      func(rs routing.RouteSet, rules []routing.RouteRule) any { return makeRouteSetSnapshot(rs, rules) }}
}

// Deprecated: 使用 mod/routing。
type Outbound = routing.Outbound

// Deprecated: 使用 mod/routing。
type OutboundInUseError = routing.OutboundInUseError

// Deprecated: 使用 mod/routing。
type WarpAccount = routing.WarpAccount

// Deprecated: 使用 mod/routing。
const (
	WarpStatusPending = routing.WarpStatusPending
	WarpStatusReady   = routing.WarpStatusReady
	WarpStatusFailed  = routing.WarpStatusFailed
)

// Deprecated: 使用 mod/routing。
func (s *Store) CreateOutbound(ctx context.Context, o Outbound) (Outbound, error) {
	return s.RoutingRepository().CreateOutbound(ctx, o)
}

// Deprecated: 使用 mod/routing。
func (s *Store) GetOutbound(ctx context.Context, id int64) (Outbound, error) {
	return s.RoutingRepository().GetOutbound(ctx, id)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListOutbounds(ctx context.Context) ([]Outbound, error) {
	return s.RoutingRepository().ListOutbounds(ctx)
}

// Deprecated: 使用 mod/routing。
func (s *Store) UpdateOutbound(ctx context.Context, o Outbound) (Outbound, error) {
	return s.RoutingRepository().UpdateOutbound(ctx, o)
}

// Deprecated: 使用 mod/routing。
func (s *Store) MarkOutboundNeedsReentry(ctx context.Context, id int64) error {
	return s.RoutingRepository().MarkOutboundNeedsReentry(ctx, id)
}

// Deprecated: 使用 mod/routing。
func (s *Store) DeleteOutbound(ctx context.Context, id int64) error {
	return s.RoutingRepository().DeleteOutbound(ctx, id)
}

// Deprecated: 使用 mod/routing。
func (s *Store) CreateOutboundWithWarpAccount(ctx context.Context, o Outbound, acc WarpAccount) (Outbound, error) {
	return s.RoutingRepository().CreateOutboundWithWarpAccount(ctx, o, acc)
}

// Deprecated: 使用 mod/routing。
func (s *Store) UpsertWarpAccount(ctx context.Context, acc WarpAccount) error {
	return s.RoutingRepository().UpsertWarpAccount(ctx, acc)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ResetWarpAccountFailed(ctx context.Context, outboundID, nodeID int64, errMsg string) error {
	return s.RoutingRepository().ResetWarpAccountFailed(ctx, outboundID, nodeID, errMsg)
}

// Deprecated: 使用 mod/routing。
func (s *Store) GetWarpAccount(ctx context.Context, outboundID, nodeID int64) (WarpAccount, error) {
	return s.RoutingRepository().GetWarpAccount(ctx, outboundID, nodeID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListWarpAccountsByOutbound(ctx context.Context, outboundID int64) ([]WarpAccount, error) {
	return s.RoutingRepository().ListWarpAccountsByOutbound(ctx, outboundID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListWarpAccountsByNode(ctx context.Context, nodeID int64) ([]WarpAccount, error) {
	return s.RoutingRepository().ListWarpAccountsByNode(ctx, nodeID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListAllWarpAccounts(ctx context.Context) (map[int64][]WarpAccount, error) {
	return s.RoutingRepository().ListAllWarpAccounts(ctx)
}

// Deprecated: 使用 mod/routing。
type RouteSet = routing.RouteSet

// Deprecated: 使用 mod/routing。
type RouteRule = routing.RouteRule

// Deprecated: 使用 mod/routing。
type OutboundRef = routing.OutboundRef

// Deprecated: 使用 mod/routing。
type RouteSetInUseError = routing.RouteSetInUseError

// Deprecated: 使用 mod/routing。
func (s *Store) CreateRouteSet(ctx context.Context, rs RouteSet, rules []RouteRule) (RouteSet, []RouteRule, error) {
	return s.RoutingRepository().CreateRouteSet(ctx, rs, rules)
}

// Deprecated: 使用 mod/routing。
func (s *Store) GetRouteSet(ctx context.Context, id int64) (RouteSet, error) {
	return s.RoutingRepository().GetRouteSet(ctx, id)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListRouteSets(ctx context.Context) ([]RouteSet, error) {
	return s.RoutingRepository().ListRouteSets(ctx)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListRouteRules(ctx context.Context, routeSetID int64) ([]RouteRule, error) {
	return s.RoutingRepository().ListRouteRules(ctx, routeSetID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListAllRouteRulesGrouped(ctx context.Context) (map[int64][]RouteRule, error) {
	return s.RoutingRepository().ListAllRouteRulesGrouped(ctx)
}

// Deprecated: 使用 mod/routing。
func (s *Store) UpdateRouteSet(ctx context.Context, rs RouteSet, rules []RouteRule) (RouteSet, []RouteRule, error) {
	return s.RoutingRepository().UpdateRouteSet(ctx, rs, rules)
}

// Deprecated: 使用 mod/routing。
func (s *Store) AppendRouteRules(ctx context.Context, routeSetID int64, rules []RouteRule) ([]RouteRule, error) {
	return s.RoutingRepository().AppendRouteRules(ctx, routeSetID, rules)
}

// Deprecated: 使用 mod/routing。
func (s *Store) DeleteRouteSet(ctx context.Context, id int64) error {
	return s.RoutingRepository().DeleteRouteSet(ctx, id)
}

// Deprecated: 使用 mod/routing。
type GeoDataRecord = routing.GeoDataRecord

// Deprecated: 使用 mod/routing。
func (s *Store) ListNodeIDsByRouteSet(ctx context.Context, routeSetID int64) ([]int64, error) {
	return s.RoutingRepository().ListNodeIDsByRouteSet(ctx, routeSetID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListNodeIDsAffectedByOutbound(ctx context.Context, outboundID int64) ([]int64, error) {
	return s.RoutingRepository().ListNodeIDsAffectedByOutbound(ctx, outboundID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListNodeIDsWithRouting(ctx context.Context) ([]int64, error) {
	return s.RoutingRepository().ListNodeIDsWithRouting(ctx)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListNodeIDsAffectedByInbound(ctx context.Context, inboundID int64) ([]int64, error) {
	return s.RoutingRepository().ListNodeIDsAffectedByInbound(ctx, inboundID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListNodeIDsAffectedByTargetNode(ctx context.Context, targetNodeID int64) ([]int64, error) {
	return s.RoutingRepository().ListNodeIDsAffectedByTargetNode(ctx, targetNodeID)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListNodeIDsAffectedByUserOutbound(ctx context.Context, userID int64) ([]int64, error) {
	return s.RoutingRepository().ListNodeIDsAffectedByUserOutbound(ctx, userID)
}

// Deprecated: 使用 mod/routing。
func NodeHasCapability(capsJSON, want string) bool { return routing.NodeHasCapability(capsJSON, want) }

// Deprecated: 使用 mod/routing。
func (s *Store) UpsertGeoData(ctx context.Context, rec GeoDataRecord) error {
	return s.RoutingRepository().UpsertGeoData(ctx, rec)
}

// Deprecated: 使用 mod/routing。
func (s *Store) GetGeoData(ctx context.Context, kind string) (GeoDataRecord, error) {
	return s.RoutingRepository().GetGeoData(ctx, kind)
}

// Deprecated: 使用 mod/routing。
func (s *Store) ListGeoData(ctx context.Context) ([]GeoDataRecord, error) {
	return s.RoutingRepository().ListGeoData(ctx)
}

// Deprecated: 使用 mod/routing。
func ParseOutboundTagID(tag string) (int64, bool) { return routing.ParseOutboundTagID(tag) }
