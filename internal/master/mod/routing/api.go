// Package routing 管理路由集、出站、WARP 与地理规则数据。
package routing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"zproxy/internal/master/mod/ops"
	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

// Repository 复用现有连接池、缓存和时钟，不另开数据库。
type Repository struct {
	*db.Database
	Now              func() int64
	RecordHistory    func(context.Context, *sql.Tx, HistoryChange) (int64, error)
	Reader           Reader
	SetSettingsBatch func(context.Context, map[string]string) error
	OutboundSnapshot func(Outbound) any
	SetSnapshot      func(RouteSet, []RouteRule) any
}

// HistoryChange 交回组装层在原事务中记录配置历史。
type HistoryChange struct {
	ObjectType, ObjectID, ObjectName, Action string
	Before, After                            any
}
type Node struct {
	ID                     int64
	Name, CapabilitiesJSON string
}
type Reader interface {
	RoutingNode(context.Context, int64) (Node, error)
	RoutingNodes(context.Context) ([]Node, error)
	RoutingInboundNode(context.Context, int64) (int64, error)
	CheckRoutingUser(context.Context, int64) error
}

// AddRuleHitsTx 由流量入账事务调用，不单独提交。
func AddRuleHitsTx(ctx context.Context, tx *sql.Tx, ruleID, count, reportTime int64) error {
	return addRuleHitsTx(ctx, tx, ruleID, count, reportTime)
}

type HTTP struct {
	ops.HTTPHooks
	Store                           *Repository
	ParseIDParam                    func(*http.Request, string) (int64, error)
	ServerErrorWithCode             func(http.ResponseWriter, *http.Request, int, string, string, string, error, ...any)
	RoutingCrypto                   *CryptoManager
	WarpClient                      *WarpClient
	WarpMgr                         *WarpManager
	GeoSvc                          *GeoService
	ApplyChange                     func(context.Context, ...int64)
	ValidateHTTPURL                 func(string) (string, error)
	ErrOutboundLoop, ErrNodeOffline error
	Hub                             interface {
		Online(int64) bool
		Request(context.Context, int64, wire.Type, any) (wire.Envelope, error)
	}
	Status func(int64) (NodeStatus, bool)
}
type NodeStatus struct {
	Online    bool
	Heartbeat *wire.Heartbeat
}

// CryptoManager 使用 secret.key 派生的子密钥（purpose = zproxy-wg-key-v1）加解密出站敏感字段与 WARP token。
type CryptoManager struct {
	codec   ops.SecretCodec
	store   *Repository
	dataDir string
	log     *slog.Logger

	mu     sync.Mutex
	subKey []byte
}

const KeyPurpose = "zproxy-wg-key-v1"

// ErrNeedsReentry 表示出站凭据因密钥变更无法解密。
var ErrNeedsReentry = errors.New("outbound credentials need re-entry")

func NewCryptoManager(st *Repository, codec ops.SecretCodec, dataDir string, log *slog.Logger) *CryptoManager {
	return newCryptoManager(st, codec, dataDir, log)
}

// MaskOutboundSettings 去除出站 settings 中的敏感字段（API 响应不返回密码/私钥）。
func MaskOutboundSettings(typ string, stored string) json.RawMessage {
	return maskOutboundSettings(typ, stored)
}

// NormalizeDomainStrategy 校验并规范化出站 domain_strategy（B05）：
// 统一使用 wire/内核枚举（""、ipv4_only、ipv6_only、prefer_v4、prefer_v6），
// 同时兼容转换历史前端遗留值（AsIs -> ""、UseIPv4 -> prefer_v4、UseIPv6 -> prefer_v6）。
func NormalizeDomainStrategy(raw string) (string, error) {
	return normalizeDomainStrategy(raw)
}

// NormalizeDomainStrategyCompat 对历史已落库值做尽力兼容转换，未知值原样返回。
func NormalizeDomainStrategyCompat(raw string) string {
	return normalizeDomainStrategyCompat(raw)
}

type GeoService struct {
	store         *Repository
	dir           string
	httpClient    *http.Client
	customHTTPCli bool
	log           *slog.Logger
	onUpdated     func(ctx context.Context)

	mu       sync.Mutex
	updating map[string]bool
}

const (
	GeoKindGeoSite = "geosite"
	GeoKindGeoIP   = "geoip"

	SettingGeoSiteSource     = "geodata.geosite_source"
	SettingGeoIPSource       = "geodata.geoip_source"
	SettingGeoAutoUpdate     = "geodata.auto_update"
	SettingGeoAllowPrivateIP = "geodata.allow_private_ip"

	URLV2FlyGeoSite      = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
	URLV2FlyGeoIP        = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
	URLLoyalsoldierSite  = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	URLLoyalsoldierGeoIP = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"

	maxGeoDataBytes = 128 << 20 // 128 MiB 安全上限
)

// ErrGeoUpdateBusy 表示指定类型的 GeoData 正在更新中。
var ErrGeoUpdateBusy = errors.New("geodata: update already in progress")

func NewGeoService(st *Repository, dataDir string, log *slog.Logger, onUpdated func(ctx context.Context)) *GeoService {
	return newGeoService(st, dataDir, log, onUpdated)
}

// ResolveSourceURL 将预设名（"v2fly" | "loyalsoldier" | ""）或自定义 URL 展开为实际下载地址。
func ResolveSourceURL(kind, raw string) string {
	return resolveSourceURL(kind, raw)
}

type OutboundDTO struct {
	ID              int64                      `json:"id"`
	Tag             string                     `json:"tag"`
	Name            string                     `json:"name"`
	Type            string                     `json:"type"`
	NodeID          *int64                     `json:"node_id"`
	TargetInboundID *int64                     `json:"target_inbound_id,omitempty"`
	ViaUserID       *int64                     `json:"via_user_id,omitempty"`
	Settings        json.RawMessage            `json:"settings"`
	NeedsReentry    bool                       `json:"needs_reentry"`
	EgressDelivery  *outboundEgressDeliveryDTO `json:"egress_delivery,omitempty"`
	CreatedAt       int64                      `json:"created_at"`
	UpdatedAt       int64                      `json:"updated_at"`
}

type Outbound struct {
	ID              int64
	Name            string
	Type            string // direct | socks5 | http | node | wireguard
	NodeID          *int64
	TargetInboundID *int64
	ViaUserID       *int64
	SettingsJSON    string // 敏感字段已加密
	NeedsReentry    bool
	CreatedAt       int64
	UpdatedAt       int64
}

// OutboundInUseError 表示出站仍被分流规则集引用，无法删除（L8 事务内原子校验）。
type OutboundInUseError struct {
	References []OutboundRef
}

type WarpAccount struct {
	OutboundID  int64
	NodeID      int64
	Status      string // pending | ready | failed
	Error       string
	DeviceID    string
	TokenEnc    string
	License     string
	SettingsEnc string
	CreatedAt   int64
	UpdatedAt   int64
}

const (
	WarpStatusPending = "pending"
	WarpStatusReady   = "ready"
	WarpStatusFailed  = "failed"
)

type GeoDataRecord struct {
	Kind      string `json:"kind"` // geosite | geoip
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	SourceURL string `json:"source_url"`
	FetchedAt int64  `json:"fetched_at"`
}

// NodeHasCapability 判断节点最近上报的 Capabilities 是否包含指定能力。
func NodeHasCapability(capsJSON, want string) bool {
	return nodeHasCapability(capsJSON, want)
}

// ParseOutboundTagID 把 "out-12" 解析为 12；非 "out-<id>" 返回 (0, false)。
func ParseOutboundTagID(tag string) (int64, bool) {
	return parseOutboundTagID(tag)
}

type RouteSet struct {
	ID              int64
	Name            string
	DefaultOutbound string // "direct" | "block" | "out-<id>"
	DomainStrategy  string // "" | "ip_if_non_match"
	SniffingJSON    string
	CreatedAt       int64
	UpdatedAt       int64
}

type RouteRule struct {
	ID             int64
	RouteSetID     int64
	Position       int
	Enabled        bool
	Outbound       string // "direct" | "block" | "out-<id>"
	ConditionsJSON string
	Remark         string
	HitCount       int64
	LastHitAt      int64
}

type OutboundRef struct {
	RouteSetID   int64  `json:"route_set_id"`
	RouteSetName string `json:"route_set_name"`
	RuleID       int64  `json:"rule_id,omitempty"` // 0 表示被设为 default_outbound
	Remark       string `json:"remark,omitempty"`
}

// RouteSetInUseError 表示分流规则集仍被节点引用，无法删除（L8 事务内原子校验）。
type RouteSetInUseError struct {
	NodeIDs []int64
}

type WarpRegistration struct {
	DeviceID string
	Token    string
	License  string
	Settings wire.WireGuardOutboundSettings
}

type WarpClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

const (
	DefaultWarpAPIBase    = "https://api.cloudflareclient.com"
	DefaultWarpAPIVersion = "v0a2158"
	SettingWarpAPIVersion = "warp.api_version"
)

// WarpManager 管理「每节点自动注册」WARP 出站的异步注册、重试与节点删除注销。
type WarpManager struct {
	store   *Repository
	crypto  *CryptoManager
	client  *WarpClient
	log     *slog.Logger
	onReady func(ctx context.Context, nodeID int64)

	retryDelays []time.Duration

	mu       sync.Mutex
	inFlight map[warpKey]bool
}

func NewWarpManager(st *Repository, crypto *CryptoManager, client *WarpClient, log *slog.Logger, onReady func(ctx context.Context, nodeID int64)) *WarpManager {
	return newWarpManager(st, crypto, client, log, onReady)
}
