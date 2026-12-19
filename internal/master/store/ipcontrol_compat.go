package store

import (
	"context"
	"database/sql"
	"net/netip"

	"zproxy/internal/master/mod/ipcontrol"
)

func IPControlNode(n Node) ipcontrol.Node {
	return ipcontrol.Node{ID: n.ID, Name: n.Name, Enabled: n.Enabled, Address: n.Address, RelayAddress: n.RelayAddress,
		ReportedIPv4: n.ReportedIPv4, ReportedIPv6: n.ReportedIPv6, EgressIPs: n.EgressIPs, LocalAddrsJSON: n.LocalAddrsJSON, Egress: ParseEgressIPs(n.EgressIPs)}
}
func IPControlNodes(nodes []Node) []ipcontrol.Node {
	if nodes == nil {
		return nil
	}
	out := make([]ipcontrol.Node, len(nodes))
	for i, n := range nodes {
		out[i] = IPControlNode(n)
	}
	return out
}
func (s *Store) IPNodes(ctx context.Context) ([]ipcontrol.Node, error) {
	n, err := s.ListNodes(ctx)
	return IPControlNodes(n), err
}
func (s *Store) IPNode(ctx context.Context, id int64) (ipcontrol.Node, error) {
	n, err := s.GetNode(ctx, id)
	return IPControlNode(n), err
}
func (s *Store) IPExternal(ctx context.Context) ([]ipcontrol.External, error) {
	entries, err := s.ListEnabledExtEntrySourceIPs(ctx)
	out := make([]ipcontrol.External, len(entries))
	for i, e := range entries {
		out[i] = ipcontrol.External{EntryName: e.EntryName, Host: e.Host, SourceIPs: e.SourceIPs}
	}
	return out, err
}
func (s *Store) IPControlRepository() *ipcontrol.Repository {
	if s == nil {
		return nil
	}
	return &ipcontrol.Repository{Database: s.Database, Now: func() int64 { return Now() }, RecordHistory: func(ctx context.Context, tx *sql.Tx, change ipcontrol.HistoryChange) (int64, error) {
		return RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput(change))
	}, Reader: s, WithoutHistory: WithoutHistory, CreateEvent: s.CreateEvent}
}

// Deprecated: 使用 mod/ipcontrol。
type IPBlock = ipcontrol.IPBlock

// Deprecated: 使用 mod/ipcontrol。
type IPBlockSnapshot = ipcontrol.IPBlockSnapshot

// Deprecated: 使用 mod/ipcontrol。
type IPBlockFilter = ipcontrol.IPBlockFilter

// Deprecated: 使用 mod/ipcontrol。
type IPBlockPatch = ipcontrol.IPBlockPatch

// Deprecated: 使用 mod/ipcontrol。
type IPBlockHitDelta = ipcontrol.IPBlockHitDelta

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListIPBlocks(ctx context.Context, f IPBlockFilter) ([]IPBlock, int, error) {
	return s.IPControlRepository().ListIPBlocks(ctx, f)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) GetIPBlock(ctx context.Context, id int64) (IPBlock, error) {
	return s.IPControlRepository().GetIPBlock(ctx, id)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) GetIPBlockByPrefix(ctx context.Context, prefix string) (IPBlock, error) {
	return s.IPControlRepository().GetIPBlockByPrefix(ctx, prefix)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpsertIPBlock(ctx context.Context, in IPBlock, preserveManual bool) (out IPBlock, created bool, skipped bool, err error) {
	return s.IPControlRepository().UpsertIPBlock(ctx, in, preserveManual)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpdateIPBlock(ctx context.Context, id int64, patch IPBlockPatch) (before IPBlock, after IPBlock, err error) {
	return s.IPControlRepository().UpdateIPBlock(ctx, id, patch)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) DeleteIPBlock(ctx context.Context, id int64) (IPBlock, error) {
	return s.IPControlRepository().DeleteIPBlock(ctx, id)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) BatchDeleteIPBlocks(ctx context.Context, ids []int64) ([]IPBlock, error) {
	return s.IPControlRepository().BatchDeleteIPBlocks(ctx, ids)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListActiveIPBlocksForNode(ctx context.Context, nodeID int64, now int64) ([]IPBlock, error) {
	return s.IPControlRepository().ListActiveIPBlocksForNode(ctx, nodeID, now)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) NextIPBlockExpiry(ctx context.Context, afterUnix int64) (int64, bool, error) {
	return s.IPControlRepository().NextIPBlockExpiry(ctx, afterUnix)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListRecentlyExpiredIPBlocks(ctx context.Context, since, now int64) ([]IPBlock, error) {
	return s.IPControlRepository().ListRecentlyExpiredIPBlocks(ctx, since, now)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) AddIPBlockHitsBatch(ctx context.Context, deltas []IPBlockHitDelta) error {
	return s.IPControlRepository().AddIPBlockHitsBatch(ctx, deltas)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) CleanupExpiredAutoIPBlocks(ctx context.Context, expiredBeforeUnix int64) (int64, error) {
	return s.IPControlRepository().CleanupExpiredAutoIPBlocks(ctx, expiredBeforeUnix)
}

// Deprecated: 使用 mod/ipcontrol。
type IPBlockSettings = ipcontrol.IPBlockSettings

// Deprecated: 使用 mod/ipcontrol。
const (
	SettingIPBlockSettings        = ipcontrol.SettingIPBlockSettings
	SettingIPBlockRevision        = ipcontrol.SettingIPBlockRevision
	EventIPBlockAutoBan           = ipcontrol.EventIPBlockAutoBan
	IPBlockSourceManual           = ipcontrol.IPBlockSourceManual
	IPBlockSourceAuto             = ipcontrol.IPBlockSourceAuto
	IPBlockScopeNode              = ipcontrol.IPBlockScopeNode
	IPBlockScopeAll               = ipcontrol.IPBlockScopeAll
	IPBlockAutoModeOff            = ipcontrol.IPBlockAutoModeOff
	IPBlockAutoModeObserve        = ipcontrol.IPBlockAutoModeObserve
	IPBlockAutoModeEnforce        = ipcontrol.IPBlockAutoModeEnforce
	IPBlockAutoRetentionDays      = ipcontrol.IPBlockAutoRetentionDays
	KnownClientIPRetentionDays    = ipcontrol.KnownClientIPRetentionDays
	IPBlockCandidateRetentionDays = ipcontrol.IPBlockCandidateRetentionDays
	IPBlockCandidateMaxRows       = ipcontrol.IPBlockCandidateMaxRows
)

// Deprecated: 使用 mod/ipcontrol。
func DefaultIPBlockSettings() IPBlockSettings { return ipcontrol.DefaultIPBlockSettings() }

// Deprecated: 使用 mod/ipcontrol。
func NormalizeIPBlockPrefix(raw string) (netip.Prefix, string, error) {
	return ipcontrol.NormalizeIPBlockPrefix(raw)
}

// Deprecated: 使用 mod/ipcontrol。
func NormalizeWhitelistPrefix(raw string) (netip.Prefix, string, error) {
	return ipcontrol.NormalizeWhitelistPrefix(raw)
}

// Deprecated: 使用 mod/ipcontrol。
func ValidateIPBlockSettings(cfg IPBlockSettings) (IPBlockSettings, error) {
	return ipcontrol.ValidateIPBlockSettings(cfg)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) LoadIPBlockSettings(ctx context.Context) IPBlockSettings {
	return s.IPControlRepository().LoadIPBlockSettings(ctx)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) SaveIPBlockSettings(ctx context.Context, cfg IPBlockSettings) (IPBlockSettings, error) {
	return s.IPControlRepository().SaveIPBlockSettings(ctx, cfg)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) LoadIPBlockRevision(ctx context.Context) int64 {
	return s.IPControlRepository().LoadIPBlockRevision(ctx)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) SaveIPBlockRevision(ctx context.Context, rev int64) error {
	return s.IPControlRepository().SaveIPBlockRevision(ctx, rev)
}

// Deprecated: 使用 mod/ipcontrol。
type KnownClientIPRecord = ipcontrol.KnownClientIPRecord

// Deprecated: 使用 mod/ipcontrol。
type KnownUserBrief = ipcontrol.KnownUserBrief

// Deprecated: 使用 mod/ipcontrol。
type IPBlockCandidate = ipcontrol.IPBlockCandidate

// Deprecated: 使用 mod/ipcontrol。
const (
	CandidateVerdictWouldBlock = ipcontrol.CandidateVerdictWouldBlock
	CandidateVerdictKnownUser  = ipcontrol.CandidateVerdictKnownUser
)

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpsertKnownClientIPsBatch(ctx context.Context, records []KnownClientIPRecord) error {
	return s.IPControlRepository().UpsertKnownClientIPsBatch(ctx, records)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) FindKnownUsersForPrefix(ctx context.Context, pfx netip.Prefix, sinceUnix int64, limit int) ([]KnownUserBrief, error) {
	return s.IPControlRepository().FindKnownUsersForPrefix(ctx, pfx, sinceUnix, limit)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) CleanupOldKnownClientIPs(ctx context.Context, olderThanUnix int64) (int64, error) {
	return s.IPControlRepository().CleanupOldKnownClientIPs(ctx, olderThanUnix)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpsertIPBlockCandidate(ctx context.Context, c IPBlockCandidate) error {
	return s.IPControlRepository().UpsertIPBlockCandidate(ctx, c)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListIPBlockCandidates(ctx context.Context, page, pageSize int) ([]IPBlockCandidate, int, error) {
	return s.IPControlRepository().ListIPBlockCandidates(ctx, page, pageSize)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) FindIPBlockCandidatesForAddr(ctx context.Context, addr netip.Addr) ([]IPBlockCandidate, error) {
	return s.IPControlRepository().FindIPBlockCandidatesForAddr(ctx, addr)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) DeleteIPBlockCandidate(ctx context.Context, id int64) (string, error) {
	return s.IPControlRepository().DeleteIPBlockCandidate(ctx, id)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ClearIPBlockCandidates(ctx context.Context) (int64, error) {
	return s.IPControlRepository().ClearIPBlockCandidates(ctx)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) CleanupOldIPBlockCandidates(ctx context.Context, olderThanUnix int64) (int64, error) {
	return s.IPControlRepository().CleanupOldIPBlockCandidates(ctx, olderThanUnix)
}

// Deprecated: 使用 mod/ipcontrol。
type IPListASN = ipcontrol.IPListASN

// Deprecated: 使用 mod/ipcontrol。
type IPList = ipcontrol.IPList

// Deprecated: 使用 mod/ipcontrol。
type IPListSnapshot = ipcontrol.IPListSnapshot

// Deprecated: 使用 mod/ipcontrol。
type IPListPatch = ipcontrol.IPListPatch

// Deprecated: 使用 mod/ipcontrol。
type IPListHitDelta = ipcontrol.IPListHitDelta

// Deprecated: 使用 mod/ipcontrol。
type KnownClientIPUser = ipcontrol.KnownClientIPUser

// Deprecated: 使用 mod/ipcontrol。
const (
	IPListKindCountry      = ipcontrol.IPListKindCountry
	IPListKindASN          = ipcontrol.IPListKindASN
	IPListKindURL          = ipcontrol.IPListKindURL
	IPListActionBlock      = ipcontrol.IPListActionBlock
	IPListActionObserve    = ipcontrol.IPListActionObserve
	SettingIPListRevision  = ipcontrol.SettingIPListRevision
	IPListScopeEmptyErrMsg = ipcontrol.IPListScopeEmptyErrMsg
)

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListIPLists(ctx context.Context) ([]IPList, error) {
	return s.IPControlRepository().ListIPLists(ctx)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) GetIPList(ctx context.Context, id int64) (IPList, error) {
	return s.IPControlRepository().GetIPList(ctx, id)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) CreateIPList(ctx context.Context, l IPList) (IPList, error) {
	return s.IPControlRepository().CreateIPList(ctx, l)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpdateIPList(ctx context.Context, id int64, patch IPListPatch) (IPList, bool, error) {
	return s.IPControlRepository().UpdateIPList(ctx, id, patch)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) DeleteIPList(ctx context.Context, id int64) (IPList, error) {
	return s.IPControlRepository().DeleteIPList(ctx, id)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) RestoreIPListSnapshot(ctx context.Context, snap IPListSnapshot) (IPList, error) {
	return s.IPControlRepository().RestoreIPListSnapshot(ctx, snap)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpdateIPListFetchSuccess(ctx context.Context, id int64, sha string, v4Count, v6Count int, fetchAt int64) error {
	return s.IPControlRepository().UpdateIPListFetchSuccess(ctx, id, sha, v4Count, v6Count, fetchAt)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) UpdateIPListFetchError(ctx context.Context, id int64, fetchAt int64, lastErr string) error {
	return s.IPControlRepository().UpdateIPListFetchError(ctx, id, fetchAt, lastErr)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) AddIPListHitsBatch(ctx context.Context, deltas []IPListHitDelta) error {
	return s.IPControlRepository().AddIPListHitsBatch(ctx, deltas)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListActiveIPListsForNode(ctx context.Context, nodeID int64) ([]IPList, error) {
	return s.IPControlRepository().ListActiveIPListsForNode(ctx, nodeID)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListDistinctIPListSHAs(ctx context.Context) (map[string]struct{}, error) {
	return s.IPControlRepository().ListDistinctIPListSHAs(ctx)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListIPListIDsBySHA(ctx context.Context, sha string) ([]int64, error) {
	return s.IPControlRepository().ListIPListIDsBySHA(ctx, sha)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) LoadIPListRevision(ctx context.Context) (int64, error) {
	return s.IPControlRepository().LoadIPListRevision(ctx)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) SaveIPListRevision(ctx context.Context, rev int64) error {
	return s.IPControlRepository().SaveIPListRevision(ctx, rev)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListKnownClientIPsSince(ctx context.Context, sinceUnix int64) ([]KnownClientIPUser, error) {
	return s.IPControlRepository().ListKnownClientIPsSince(ctx, sinceUnix)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListKnownUsersByIPSince(ctx context.Context, normIP string, sinceUnix int64) ([]KnownClientIPUser, error) {
	return s.IPControlRepository().ListKnownUsersByIPSince(ctx, normIP, sinceUnix)
}

// Deprecated: 使用 mod/ipcontrol。
func (s *Store) ListAllActiveIPBlocks(ctx context.Context, now int64) ([]IPBlock, error) {
	return s.IPControlRepository().ListAllActiveIPBlocks(ctx, now)
}

// IPUserNames 为管控查询提供用户名快照。
func (s *Store) IPUserNames(ctx context.Context) (map[int64]string, error) {
	users, err := s.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(users))
	for _, u := range users {
		out[u.ID] = u.Name
	}
	return out, nil
}
func (s *Store) IPSubBans(ctx context.Context, now int64) ([]ipcontrol.SubIPBan, error) {
	bans, err := s.ListActiveSubIPBans(ctx, now)
	if err != nil {
		return nil, err
	}
	out := make([]ipcontrol.SubIPBan, len(bans))
	for i, b := range bans {
		out[i] = ipcontrol.SubIPBan(b)
	}
	return out, nil
}
