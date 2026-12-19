// Package ipcontrol 管理 IP 名单、封禁、候选与节点下发。
package ipcontrol

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

// Repository 复用现有连接池、缓存和时钟，不另开数据库。
type Repository struct {
	*db.Database
	Now            func() int64
	RecordHistory  func(context.Context, *sql.Tx, HistoryChange) (int64, error)
	Reader         Reader
	WithoutHistory func(context.Context) context.Context
	CreateEvent    func(context.Context, string, int64, int64, int64, any) error
}

// HistoryChange 交回组装层在原事务中记录配置历史。
type HistoryChange struct {
	ObjectType, ObjectID, ObjectName, Action string
	Before, After                            any
}
type Node struct {
	ID                                                                                 int64
	Enabled                                                                            bool
	Name, Address, RelayAddress, ReportedIPv4, ReportedIPv6, EgressIPs, LocalAddrsJSON string
	Egress                                                                             []string
}
type External struct {
	EntryName, Host string
	SourceIPs       []string
}
type Reader interface {
	IPUserNames(context.Context) (map[int64]string, error)
	IPSubBans(context.Context, int64) ([]SubIPBan, error)
	IPNodes(context.Context) ([]Node, error)
	IPNode(context.Context, int64) (Node, error)
	IPExternal(context.Context) ([]External, error)
}

// DisableOrphansTx 在删除节点的同一事务内停用已无目标的规则。
func DisableOrphansTx(ctx context.Context, tx *sql.Tx, id, now int64) error {
	return disableOrphansTx(ctx, tx, id, now)
}

type HTTP struct {
	MaxQueryPage int
	ops.HTTPHooks
	Store                 *Repository
	ParseIDParam          func(*http.Request, string) (int64, error)
	ServerErrorWithCode   func(http.ResponseWriter, *http.Request, int, string, string, string, error, ...any)
	Hub                   Transport
	Log                   *slog.Logger
	IPGeo                 *ipgeo.Service
	IPList                *ListManager
	IPBlock               *BlockManager
	SourceIndex           Sources
	AuthenticateAgentNode func(*http.Request) (Node, bool)
	StatusPageEnabled     func() bool
	WriteFake404          func(http.ResponseWriter, *http.Request)
	Kicks                 func(context.Context) []KickedIPResponse
}
type Transport interface {
	OnlineNodeIDs() []int64
	Send(int64, wire.Type, any) error
	SnapshotOnlineSourceAddrs(context.Context) []netip.Addr
	ListAllOnlineSourceIPs(context.Context) []netip.Addr
	DeleteKickedIP(context.Context, int64, string) bool
}
type Sources func(context.Context, []Node) (SourceIndex, error)
type SourceIndex map[netip.Addr]Source
type Source struct{ SourceKind, SourceName string }

func (s *HTTP) Register(mux *http.ServeMux) {
	s.registerIPBlockRoutes(mux)
	s.registerIPListRoutes(mux)
}

// SubIPBan 是订阅封禁的只读投影。
type SubIPBan struct {
	ID        int64  `json:"id"`
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	Source    string `json:"source"` // auto | manual
	Attempts  int    `json:"attempts"`
	BannedAt  int64  `json:"banned_at"`
	ExpiresAt int64  `json:"expires_at"` // 0 表示永久封禁
	CreatedBy string `json:"created_by"`
}

// PendingPush 返回待推送目标的独立快照。
func (m *ListManager) PendingPush() (bool, map[int64]struct{}) {
	m.pushMu.Lock()
	defer m.pushMu.Unlock()
	return m.pushAll, maps.Clone(m.pushNodes)
}
func (m *BlockManager) PendingPush() (bool, map[int64]struct{}) {
	m.pushMu.Lock()
	defer m.pushMu.Unlock()
	return m.pushAll, maps.Clone(m.pushNodes)
}
func (m *ListManager) ClearPendingPush() {
	m.pushMu.Lock()
	defer m.pushMu.Unlock()
	m.pushAll = false
	clear(m.pushNodes)
}
func (m *ListManager) Files() *FileStore { return m.files }
func (m *ListManager) Fetcher() *Fetcher { return m.fetcher }

// V4Range 表示闭区间 [First, Last] 的 IPv4 地址段。
type V4Range struct {
	First uint32
	Last  uint32
}

// V6Range 表示闭区间 [First, Last] 的 IPv6 地址段（大端 16 字节）。
type V6Range struct {
	First [16]byte
	Last  [16]byte
}

// BuiltList 是生成后的规范化名单结果。
type BuiltList struct {
	V4Prefixes []netip.Prefix
	V6Prefixes []netip.Prefix
	Body       []byte
	SHA256     string
}

// CompiledList 是已排序的无重叠区间快照，支持 O(log N) 查询单 IP 是否命中。
type CompiledList struct {
	v4 []V4Range
	v6 []u128Range
}

const (
	MaxPrefixesPerList = 100000
	MaxPrefixesPerNode = 100000
	MaxFetchBytes      = 10 << 20 // 10 MiB
	MinV4PrefixBits    = 8        // 丢弃宽于 /8 的 IPv4 段
	MinV6PrefixBits    = 16       // 丢弃宽于 /16 的 IPv6 段
)

var (
	ErrTooManyPrefixes = errors.New("iplist: prefix count exceeds 100000 limit")
	ErrEmptyList       = errors.New("iplist: no valid public IP ranges found")
)

// BuildFromRanges 将原始 v4/v6 区间扣减私网保留段、合并相邻/重叠区间并拆分为最小规范化 CIDR 文本。
func BuildFromRanges(rawV4 [][2]uint32, rawV6 [][2][16]byte, maxPrefixes int) (*BuiltList, error) {
	return buildFromRanges(rawV4, rawV6, maxPrefixes)
}

// FormatCIDRText 按契约格式化：先 v4 后 v6，每行一个规范化 CIDR，\n 结尾。
func FormatCIDRText(v4, v6 []netip.Prefix) ([]byte, string) {
	return formatCIDRText(v4, v6)
}

// ParseTextList 解析外部订阅文本：支持单 IP、CIDR、a-b 区间，支持 # / ; 注释与行尾说明；
// 自动丢弃私网/保留段及宽于 IPv4 /8、IPv6 /16 的条目。
func ParseTextList(r io.Reader, maxBytes int64) (rawV4 [][2]uint32, rawV6 [][2][16]byte, err error) {
	return parseTextList(r, maxBytes)
}

// CompileFromPrefixes 从规范化 CIDR 列表构建只读查询快照。
func CompileFromPrefixes(v4, v6 []netip.Prefix) *CompiledList {
	return compileFromPrefixes(v4, v6)
}

// ParseCompiledList 从规范化 CIDR 文本构建只读查询快照。
func ParseCompiledList(body []byte) *CompiledList {
	return parseCompiledList(body)
}

// Fetcher 执行防 SSRF 的外部名单拉取（连接期校验对端 IP，防 DNS rebinding）。
type Fetcher struct {
	Timeout         time.Duration
	MaxBytes        int64
	MaxRedirects    int
	AllowPrivateIPs bool // 仅用于本地测试（如 httptest），生产环境始终为 false
}

const (
	FetchTimeout = 30 * time.Second
	MaxRedirects = 3
)

// RedactURL 去除 URL 中的查询串、用户信息与 fragment，用于日志与错误展示。
func RedactURL(raw string) string {
	return redactURL(raw)
}

// ValidateFetchURL 校验外部订阅 URL 语法与协议（仅允许 http / https）。
func ValidateFetchURL(raw string) (*url.URL, error) {
	return validateFetchURL(raw)
}

// DefaultFetcher 返回生产配置的防 SSRF 拉取器。
func DefaultFetcher() *Fetcher {
	return defaultFetcher()
}

type IPListPreviewUser struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

const AgentIPListPathPrefix = "/api/agent/ip-lists/"

// KickedIPResponse 对应 GET /api/kicked-ips 与 lookup.kicks 的单条结构。
type KickedIPResponse struct {
	UserID    int64  `json:"user_id"`
	UserName  string `json:"user_name"`
	IP        string `json:"ip"`
	ExpiresAt int64  `json:"expires_at"`
}

type LookupListHit struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	Enabled bool   `json:"enabled"`
}

type LookupKnownUser struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type ProtectedPrefix struct {
	prefix netip.Prefix
	label  string
}

type BlockManager struct {
	offline error
	sources func(context.Context, []Node) (SourceIndex, error)
	cfg     *config.Config
	store   *Repository
	hub     Transport
	log     *slog.Logger
	now     func() time.Time

	revMu   sync.Mutex
	lastRev int64

	nodeLocksMu sync.Mutex
	nodeLocks   map[int64]*sync.Mutex

	pushMu        sync.Mutex
	pushAll       bool
	pushNodes     map[int64]struct{}
	pushTimer     *time.Timer
	pushStopped   bool
	pushScheduled uint64
	debounce      time.Duration

	failMu   sync.Mutex
	failWin  map[string]*failWindowState
	recentOK map[string]int64 // prefix -> 最近一次收到 24h 内 LastOK 的时间（保护同 /64）

	watchMu       sync.Mutex
	watchRunning  bool
	watchStopped  bool
	watchResetGen uint64
	watchResetAt  int64
	watchWake     chan struct{}
	watchCtx      context.Context
	watchWG       *sync.WaitGroup
}

func NewBlockManager(offline error, cfg *config.Config, st *Repository, h Transport, log *slog.Logger, nowFn func() time.Time) *BlockManager {
	return newBlockManager(offline, cfg, st, h, log, nowFn)
}

func BuildAllowList(settings IPBlockSettings, nodes []Node, extEntries ...External) []string {
	return buildAllowList(settings, nodes, extEntries...)
}

func FindProtectedConflict(pfx netip.Prefix, protected []ProtectedPrefix) (string, bool) {
	return findProtectedConflict(pfx, protected)
}

// IPListNodeStatus 对应 GET /api/ip-lists/nodes 单条响应。
type IPListNodeStatus struct {
	NodeID         int64  `json:"node_id"`
	NodeName       string `json:"node_name"`
	Online         bool   `json:"online"`
	State          string `json:"state"` // ok | userspace_only | error | pending
	Error          string `json:"error"`
	Revision       int64  `json:"revision"`
	TargetRevision int64  `json:"target_revision"`
	UpdatedAt      int64  `json:"updated_at"`
}

type ListManager struct {
	store   *Repository
	hub     Transport
	ipgeo   *ipgeo.Service
	files   *FileStore
	fetcher *Fetcher
	log     *slog.Logger
	now     func() time.Time

	revMu   sync.Mutex
	lastRev int64

	nodeLocksMu sync.Mutex
	nodeLocks   map[int64]*sync.Mutex

	pushMu      sync.Mutex
	pushAll     bool
	pushNodes   map[int64]struct{}
	pushTimer   *time.Timer
	pushStopped bool
	debounce    time.Duration

	statusMu       sync.RWMutex
	nodeReports    map[int64]ipListNodeReportState
	targetRevision map[int64]int64

	// 串行化名单生成/拉取，保证同一时间只跑一个
	genMu            sync.Mutex
	gcMu             sync.Mutex // 保护「写文件 + 写库」与 GC 互斥，防止并发 GC 误删新写文件
	skipDropMu       sync.Mutex
	skipDrop         map[int64]bool
	queueMu          sync.Mutex
	queueSet         map[int64]struct{}
	queueOrder       []int64
	queueWake        chan struct{}
	pushAfterRestore atomic.Bool
}

func NewListManager(st *Repository, h Transport, geo *ipgeo.Service, dataDir string, log *slog.Logger, nowFn func() time.Time) *ListManager {
	return newListManager(st, h, geo, dataDir, log, nowFn)
}

func ListAppliesToNode(l IPList, nodeID int64) bool {
	return listAppliesToNode(l, nodeID)
}

// IPBlock 表示一条节点来源 IP/CIDR 屏蔽记录（IPBLOCK1）。
type IPBlock struct {
	ID         int64   `json:"id"`
	Prefix     string  `json:"prefix"`
	Remark     string  `json:"remark"`
	Source     string  `json:"source"`
	Reason     string  `json:"reason"`
	AllNodes   bool    `json:"all_nodes"`
	NodeIDs    []int64 `json:"node_ids"`
	Enabled    bool    `json:"enabled"`
	ExpiresAt  int64   `json:"expires_at"`
	HitCount   int64   `json:"hit_count"`
	HitPackets int64   `json:"hit_packets"`
	LastHitAt  int64   `json:"last_hit_at"`
	CreatedBy  string  `json:"created_by"`
	CreatedAt  int64   `json:"created_at"`
	UpdatedAt  int64   `json:"updated_at"`
}

// IPBlockSnapshot 用于 V9D 配置变更历史与回滚。
type IPBlockSnapshot struct {
	ID        int64   `json:"id"`
	Prefix    string  `json:"prefix"`
	Remark    string  `json:"remark"`
	Source    string  `json:"source"`
	Reason    string  `json:"reason"`
	AllNodes  bool    `json:"all_nodes"`
	NodeIDs   []int64 `json:"node_ids"`
	Enabled   bool    `json:"enabled"`
	ExpiresAt int64   `json:"expires_at"`
}

// IPBlockFilter 用于分页查询来源 IP 屏蔽列表。
type IPBlockFilter struct {
	Query    string
	Source   string // "" | manual | auto
	Status   string // "" | active | expired | disabled
	Page     int
	PageSize int
}

// IPBlockPatch 描述 PATCH /api/ip-blocks/{id} 的可选更新字段。
type IPBlockPatch struct {
	Remark    *string
	NodeIDs   *[]int64 // nil = 不改；空切片 = 全部节点（all_nodes=true）；非空 = 指定节点（all_nodes=false）
	ExpiresAt *int64
	Enabled   *bool
}

// IPBlockHitDelta 描述单条屏蔽记录的增量命中统计。
type IPBlockHitDelta struct {
	EntryID  int64
	Count    int64
	Packets  int64
	LastSeen int64
}

// IPBlockSettings 定义节点来源 IP 屏蔽的自动封禁与白名单设置。
type IPBlockSettings struct {
	AutoMode      string   `json:"auto_mode"`      // off | observe | enforce，默认 off
	FailThreshold int      `json:"fail_threshold"` // 5-1000，默认 20
	ScanPorts     int      `json:"scan_ports"`     // 3-32，默认 8
	WindowMin     int      `json:"window_min"`     // 1-60，默认 10
	BanMin        int      `json:"ban_min"`        // 5-43200，默认 60
	AutoScope     string   `json:"auto_scope"`     // node | all，默认 node
	KnownIPDays   int      `json:"known_ip_days"`  // 0-90，默认 30，0 = 不保护
	IPv6Prefix    int      `json:"ipv6_prefix"`    // 64 | 128，默认 64
	Whitelist     []string `json:"whitelist"`      // 归一化 CIDR 列表
}

const (
	SettingIPBlockSettings = "ip_block_settings"
	SettingIPBlockRevision = "ip_block_revision"
	EventIPBlockAutoBan    = "ip_block.auto_ban"

	IPBlockSourceManual = "manual"
	IPBlockSourceAuto   = "auto"

	IPBlockScopeNode = "node"
	IPBlockScopeAll  = "all"

	IPBlockAutoModeOff     = "off"
	IPBlockAutoModeObserve = "observe"
	IPBlockAutoModeEnforce = "enforce"

	IPBlockAutoRetentionDays      = 30
	KnownClientIPRetentionDays    = 90
	IPBlockCandidateRetentionDays = 7
	IPBlockCandidateMaxRows       = 1000
)

// DefaultIPBlockSettings 返回默认自动屏蔽设置。
func DefaultIPBlockSettings() IPBlockSettings {
	return defaultIPBlockSettings()
}

// NormalizeIPBlockPrefix 解析并归一化单个 IP 或 CIDR（Unmap + Masked），
// 拒绝前缀长度短于 IPv4 /8 或 IPv6 /16 的宽网段（含 0.0.0.0/0、::/0）。
func NormalizeIPBlockPrefix(raw string) (netip.Prefix, string, error) {
	return normalizeIPBlockPrefix(raw)
}

// NormalizeWhitelistPrefix 解析并归一化白名单 IP/CIDR（允许任意合法非零前缀，如 10.0.0.0/8）。
func NormalizeWhitelistPrefix(raw string) (netip.Prefix, string, error) {
	return normalizeWhitelistPrefix(raw)
}

// ValidateIPBlockSettings 校验并规范化自动屏蔽设置。
func ValidateIPBlockSettings(cfg IPBlockSettings) (IPBlockSettings, error) {
	return validateIPBlockSettings(cfg)
}

// KnownClientIPRecord 描述一条待批量写入的已知用户来源 IP 记录（来自已认证在线 IP 上报）。
type KnownClientIPRecord struct {
	IP       string
	UserID   int64
	LastSeen int64
}

// KnownUserBrief 描述候选条目中关联的已知用户信息。
type KnownUserBrief struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// IPBlockCandidate 表示自动屏蔽试运行或命中已知用户 IP 后记录的候选条目（IPBLOCK2）。
type IPBlockCandidate struct {
	ID           int64            `json:"id"`
	Prefix       string           `json:"prefix"`
	NodeID       int64            `json:"node_id"`
	NodeName     string           `json:"node_name"`
	Verdict      string           `json:"verdict"`
	FailCount    int              `json:"fail_count"`
	PortCount    int              `json:"port_count"`
	TriggerCount int              `json:"trigger_count"`
	Users        []KnownUserBrief `json:"users,omitempty"`
	Reason       string           `json:"reason"`
	FirstSeen    int64            `json:"first_seen"`
	LastSeen     int64            `json:"last_seen"`
}

const (
	CandidateVerdictWouldBlock = "would_block"
	CandidateVerdictKnownUser  = "known_user"
)

// IPListASN 表示 ASN 名单中的单个运营商条目。
type IPListASN struct {
	ASN  uint32 `json:"asn"`
	Name string `json:"name"`
}

// IPList 表示一条 IP 名单记录（IPLIST1）。
type IPList struct {
	ID            int64       `json:"id"`
	Name          string      `json:"name"`
	Kind          string      `json:"kind"` // country | asn | url
	CountryCodes  []string    `json:"country_codes"`
	ASNs          []IPListASN `json:"asns"`
	URL           string      `json:"url"`
	RefreshHours  int         `json:"refresh_hours"`
	Action        string      `json:"action"` // block | observe
	Enabled       bool        `json:"enabled"`
	AllNodes      bool        `json:"all_nodes"`
	NodeIDs       []int64     `json:"node_ids"`
	SHA256        string      `json:"-"` // 内部内容哈希，不暴露给前端
	PrefixCountV4 int         `json:"prefix_count_v4"`
	PrefixCountV6 int         `json:"prefix_count_v6"`
	LastFetchAt   int64       `json:"last_fetch_at"`
	LastSuccessAt int64       `json:"last_success_at"`
	LastError     string      `json:"last_error"`
	HitCount      int64       `json:"hit_count"`
	HitPackets    int64       `json:"hit_packets"`
	LastHitAt     int64       `json:"last_hit_at"`
	CreatedAt     int64       `json:"created_at"`
	UpdatedAt     int64       `json:"updated_at"`
}

// IPListSnapshot 用于 V9D 配置变更历史与回滚。
type IPListSnapshot struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	CountryCodes []string `json:"country_codes"`
	ASNs         []uint32 `json:"asns"`
	URL          string   `json:"url"`
	RefreshHours int      `json:"refresh_hours"`
	Action       string   `json:"action"`
	Enabled      bool     `json:"enabled"`
	AllNodes     bool     `json:"all_nodes"`
	NodeIDs      []int64  `json:"node_ids"`
}

// IPListPatch 描述 PATCH /api/ip-lists/{id} 的可选更新字段。
type IPListPatch struct {
	Name         *string
	CountryCodes *[]string
	ASNs         *[]uint32
	URL          *string
	RefreshHours *int
	Action       *string
	Enabled      *bool
	NodeIDs      *[]int64 // nil = 不改；空切片 = 全部节点；非空 = 指定节点
}

// IPListHitDelta 描述单条名单的增量命中统计。
type IPListHitDelta struct {
	ListID   int64
	Count    int64
	Packets  int64
	LastSeen int64
}

// KnownClientIPUser 用于 preview/lookup 关联已知用户来源 IP。
type KnownClientIPUser struct {
	UserID   int64
	UserName string
	IP       string
}

const (
	IPListKindCountry = "country"
	IPListKindASN     = "asn"
	IPListKindURL     = "url"

	IPListActionBlock   = "block"
	IPListActionObserve = "observe"

	SettingIPListRevision = "ip_list_revision"

	IPListScopeEmptyErrMsg = "生效服务器已全部删除，名单已停用"
)

// FileStore 管理 <data_dir>/ip-lists/<sha256>.txt 内容寻址文件与编译缓存。
type FileStore struct {
	dir string

	mu    sync.RWMutex
	cache map[string]*CompiledList
}

var ErrCorruptedFile = errors.New("iplist: file content sha256 mismatch")

// NewFileStore 创建名单文件存储（目录在首次写入时自动创建）。
func NewFileStore(dataDir string) *FileStore {
	return newFileStore(dataDir)
}

// IsValidSHA256 校验 64 位小写 hex 字符串。
func IsValidSHA256(sha string) bool {
	return isValidSHA256(sha)
}
