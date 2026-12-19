package routing

import (
	"context"
	"encoding/json"
	"log/slog"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/mod/ops"
	impl "zproxy/internal/master/mod/routing"
	"zproxy/internal/master/store"
)

// Deprecated: 使用 mod/routing。
type WarpManager = impl.WarpManager

// Deprecated: 使用 mod/routing。
func NewWarpManager(st *store.Store, crypto *CryptoManager, client *WarpClient, log *slog.Logger, onReady func(ctx context.Context, nodeID int64)) *WarpManager {
	return impl.NewWarpManager(st.RoutingRepository(), crypto, client, log, onReady)
}

// Deprecated: 使用 mod/routing。
type WarpRegistration = impl.WarpRegistration

// Deprecated: 使用 mod/routing。
type WarpClient = impl.WarpClient

// Deprecated: 使用 mod/routing。
const (
	DefaultWarpAPIBase    = impl.DefaultWarpAPIBase
	DefaultWarpAPIVersion = impl.DefaultWarpAPIVersion
	SettingWarpAPIVersion = impl.SettingWarpAPIVersion
)

// Deprecated: 使用 mod/routing。
type CryptoManager = impl.CryptoManager

// Deprecated: 使用 mod/routing。
const (
	KeyPurpose = impl.KeyPurpose
)

// Deprecated: 使用 mod/routing。
var (
	ErrNeedsReentry = impl.ErrNeedsReentry
)

// Deprecated: 使用 mod/routing。
func NewCryptoManager(st *store.Store, dataDir string, log *slog.Logger) *CryptoManager {
	return impl.NewCryptoManager(st.RoutingRepository(), ops.SecretCodec{LoadOrCreateSecretKey: auth.LoadOrCreateSecretKey, DeriveSubKey: auth.DeriveSubKey, EncryptSecret: auth.EncryptSecret, DecryptSecret: auth.DecryptSecret}, dataDir, log)
}

// Deprecated: 使用 mod/routing。
func MaskOutboundSettings(typ string, stored string) json.RawMessage {
	return impl.MaskOutboundSettings(typ, stored)
}

// Deprecated: 使用 mod/routing。
func NormalizeDomainStrategy(raw string) (string, error) { return impl.NormalizeDomainStrategy(raw) }

// Deprecated: 使用 mod/routing。
func NormalizeDomainStrategyCompat(raw string) string { return impl.NormalizeDomainStrategyCompat(raw) }

// Deprecated: 使用 mod/routing。
type GeoService = impl.GeoService

// Deprecated: 使用 mod/routing。
const (
	GeoKindGeoSite           = impl.GeoKindGeoSite
	GeoKindGeoIP             = impl.GeoKindGeoIP
	SettingGeoSiteSource     = impl.SettingGeoSiteSource
	SettingGeoIPSource       = impl.SettingGeoIPSource
	SettingGeoAutoUpdate     = impl.SettingGeoAutoUpdate
	SettingGeoAllowPrivateIP = impl.SettingGeoAllowPrivateIP
	URLV2FlyGeoSite          = impl.URLV2FlyGeoSite
	URLV2FlyGeoIP            = impl.URLV2FlyGeoIP
	URLLoyalsoldierSite      = impl.URLLoyalsoldierSite
	URLLoyalsoldierGeoIP     = impl.URLLoyalsoldierGeoIP
)

// Deprecated: 使用 mod/routing。
var (
	ErrGeoUpdateBusy = impl.ErrGeoUpdateBusy
)

// Deprecated: 使用 mod/routing。
func NewGeoService(st *store.Store, dataDir string, log *slog.Logger, onUpdated func(ctx context.Context)) *GeoService {
	return impl.NewGeoService(st.RoutingRepository(), dataDir, log, onUpdated)
}

// Deprecated: 使用 mod/routing。
func ResolveSourceURL(kind, raw string) string { return impl.ResolveSourceURL(kind, raw) }
