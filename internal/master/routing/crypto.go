// Package routing 实现主控侧 E2 出站凭据加密、Cloudflare WARP 注册与 geoip/geosite 数据管理。
package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const KeyPurpose = "zproxy-wg-key-v1"

const encPrefix = "enc:v1:"

// CryptoManager 使用 secret.key 派生的子密钥（purpose = zproxy-wg-key-v1）加解密出站敏感字段与 WARP token。
type CryptoManager struct {
	store   *store.Store
	dataDir string
	log     *slog.Logger

	mu     sync.Mutex
	subKey []byte
}

func NewCryptoManager(st *store.Store, dataDir string, log *slog.Logger) *CryptoManager {
	if log == nil {
		log = slog.Default()
	}
	return &CryptoManager{
		store:   st,
		dataDir: dataDir,
		log:     log,
	}
}

// SetMasterKey 注入主密钥（供测试使用，避免读写 dataDir/secret.key）。
func (c *CryptoManager) SetMasterKey(masterKey []byte) {
	c.mu.Lock()
	c.subKey = auth.DeriveSubKey(masterKey, KeyPurpose)
	c.mu.Unlock()
}

func (c *CryptoManager) ReloadKeyCache() {
	c.mu.Lock()
	c.subKey = nil
	c.mu.Unlock()
}

func (c *CryptoManager) getSubKey() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.subKey) == 32 {
		return c.subKey, nil
	}
	mk, err := auth.LoadOrCreateSecretKey(c.dataDir)
	if err != nil {
		return nil, fmt.Errorf("routing: load secret.key: %w", err)
	}
	c.subKey = auth.DeriveSubKey(mk, KeyPurpose)
	return c.subKey, nil
}

func (c *CryptoManager) EncryptString(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if strings.HasPrefix(plain, encPrefix) {
		return plain, nil
	}
	key, err := c.getSubKey()
	if err != nil {
		return "", err
	}
	ct, err := auth.EncryptSecret(key, []byte(plain))
	if err != nil {
		return "", err
	}
	return encPrefix + ct, nil
}

func (c *CryptoManager) DecryptString(val string) (string, error) {
	if val == "" {
		return "", nil
	}
	if !strings.HasPrefix(val, encPrefix) {
		return val, nil
	}
	key, err := c.getSubKey()
	if err != nil {
		return "", err
	}
	plain, err := auth.DecryptSecret(key, strings.TrimPrefix(val, encPrefix))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// EncryptOutboundSettings 加密出站 settings 中的敏感字段（socks5/http password、wireguard secret_key/pre_shared_key）。
func (c *CryptoManager) EncryptOutboundSettings(typ string, raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "{}", nil
	}
	switch typ {
	case wire.OutboundTypeSocks5:
		var s wire.Socks5OutboundSettings
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", err
		}
		if s.Password != "" {
			enc, err := c.EncryptString(s.Password)
			if err != nil {
				return "", err
			}
			s.Password = enc
		}
		b, err := json.Marshal(s)
		return string(b), err

	case wire.OutboundTypeHTTP:
		var s wire.HTTPOutboundSettings
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", err
		}
		if s.Password != "" {
			enc, err := c.EncryptString(s.Password)
			if err != nil {
				return "", err
			}
			s.Password = enc
		}
		b, err := json.Marshal(s)
		return string(b), err

	case wire.OutboundTypeWireGuard:
		var s wire.WireGuardOutboundSettings
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", err
		}
		if s.SecretKey != "" {
			enc, err := c.EncryptString(s.SecretKey)
			if err != nil {
				return "", err
			}
			s.SecretKey = enc
		}
		if s.PreSharedKey != "" {
			enc, err := c.EncryptString(s.PreSharedKey)
			if err != nil {
				return "", err
			}
			s.PreSharedKey = enc
		}
		b, err := json.Marshal(s)
		return string(b), err

	default:
		return string(raw), nil
	}
}

// DecryptOutboundSettings 解密数据库中的出站 settings（用于 configbuild 下发给 Agent）。
func (c *CryptoManager) DecryptOutboundSettings(typ string, stored string) (json.RawMessage, error) {
	if stored == "" {
		return json.RawMessage("{}"), nil
	}
	switch typ {
	case wire.OutboundTypeSocks5:
		var s wire.Socks5OutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return nil, err
		}
		if s.Password != "" {
			dec, err := c.DecryptString(s.Password)
			if err != nil {
				return nil, err
			}
			s.Password = dec
		}
		b, err := json.Marshal(s)
		return b, err

	case wire.OutboundTypeHTTP:
		var s wire.HTTPOutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return nil, err
		}
		if s.Password != "" {
			dec, err := c.DecryptString(s.Password)
			if err != nil {
				return nil, err
			}
			s.Password = dec
		}
		b, err := json.Marshal(s)
		return b, err

	case wire.OutboundTypeWireGuard:
		var s wire.WireGuardOutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return nil, err
		}
		if s.SecretKey != "" {
			dec, err := c.DecryptString(s.SecretKey)
			if err != nil {
				return nil, err
			}
			s.SecretKey = dec
		}
		if s.PreSharedKey != "" {
			dec, err := c.DecryptString(s.PreSharedKey)
			if err != nil {
				return nil, err
			}
			s.PreSharedKey = dec
		}
		b, err := json.Marshal(s)
		return b, err

	default:
		return json.RawMessage(stored), nil
	}
}

// MaskOutboundSettings 去除出站 settings 中的敏感字段（API 响应不返回密码/私钥）。
func MaskOutboundSettings(typ string, stored string) json.RawMessage {
	if stored == "" {
		return json.RawMessage("{}")
	}
	switch typ {
	case wire.OutboundTypeSocks5:
		var s wire.Socks5OutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return json.RawMessage("{}")
		}
		hasPass := s.Password != ""
		s.Password = ""
		m := map[string]any{
			"server":       s.Server,
			"port":         s.Port,
			"username":     s.Username,
			"udp":          s.UDP,
			"has_password": hasPass,
		}
		if s.SendThroughV4 != "" {
			m["send_through_v4"] = s.SendThroughV4
		}
		if s.SendThroughV6 != "" {
			m["send_through_v6"] = s.SendThroughV6
		}
		b, _ := json.Marshal(m)
		return b

	case wire.OutboundTypeHTTP:
		var s wire.HTTPOutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return json.RawMessage("{}")
		}
		hasPass := s.Password != ""
		m := map[string]any{
			"server":       s.Server,
			"port":         s.Port,
			"username":     s.Username,
			"tls":          s.TLS,
			"server_name":  s.ServerName,
			"has_password": hasPass,
		}
		if s.SendThroughV4 != "" {
			m["send_through_v4"] = s.SendThroughV4
		}
		if s.SendThroughV6 != "" {
			m["send_through_v6"] = s.SendThroughV6
		}
		b, _ := json.Marshal(m)
		return b

	case wire.OutboundTypeWireGuard:
		var s wire.WireGuardOutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return json.RawMessage("{}")
		}
		hasKey := s.SecretKey != ""
		hasPSK := s.PreSharedKey != ""
		m := map[string]any{
			"address":            s.Address,
			"peer_public_key":    s.PeerPublicKey,
			"endpoint":           s.Endpoint,
			"reserved":           s.Reserved,
			"mtu":                s.MTU,
			"keepalive_sec":      s.KeepAliveSec,
			"domain_strategy":    NormalizeDomainStrategyCompat(s.DomainStrategy),
			"has_secret_key":     hasKey,
			"has_pre_shared_key": hasPSK,
		}
		b, _ := json.Marshal(m)
		return b

	case wire.OutboundTypeDirect:
		var s wire.DirectOutboundSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			return json.RawMessage("{}")
		}
		s.DomainStrategy = NormalizeDomainStrategyCompat(s.DomainStrategy)
		b, _ := json.Marshal(s)
		return b

	default:
		if !json.Valid([]byte(stored)) {
			return json.RawMessage("{}")
		}
		return json.RawMessage(stored)
	}
}

// HandleKeyMismatch 接入 E3 的 secret.key 指纹不匹配钩子：将无法解密的出站标记为 needs_reentry。
func (c *CryptoManager) HandleKeyMismatch(ctx context.Context) error {
	c.ReloadKeyCache()
	if c.store == nil {
		return nil
	}
	list, err := c.store.ListOutbounds(ctx)
	if err != nil {
		return fmt.Errorf("routing: list outbounds on key mismatch: %w", err)
	}
	var firstErr error
	for _, ob := range list {
		if ob.Type != wire.OutboundTypeWireGuard && ob.Type != wire.OutboundTypeSocks5 && ob.Type != wire.OutboundTypeHTTP {
			continue
		}
		if _, err := c.DecryptOutboundSettings(ob.Type, ob.SettingsJSON); err != nil {
			if merr := c.store.MarkOutboundNeedsReentry(ctx, ob.ID); merr != nil && firstErr == nil {
				firstErr = merr
			} else {
				c.log.Warn("marked outbound needs_reentry after secret.key mismatch", "outbound_id", ob.ID, "name", ob.Name)
			}
		}
	}
	// M4：同步检查 warp_accounts，将无法解密的每节点自动 WARP 记录重置为 failed，便于展示与重新注册。
	if allWarp, werr := c.store.ListAllWarpAccounts(ctx); werr == nil {
		for _, accs := range allWarp {
			for _, acc := range accs {
				if acc.SettingsEnc == "" {
					continue
				}
				if _, derr := c.DecryptOutboundSettings(wire.OutboundTypeWireGuard, acc.SettingsEnc); derr != nil {
					if uerr := c.store.ResetWarpAccountFailed(ctx, acc.OutboundID, acc.NodeID, "secret.key changed; re-registration required"); uerr != nil && firstErr == nil {
						firstErr = uerr
					} else {
						c.log.Warn("reset undecryptable warp_account after secret.key mismatch",
							"outbound_id", acc.OutboundID, "node_id", acc.NodeID)
					}
				}
			}
		}
	} else if firstErr == nil {
		firstErr = fmt.Errorf("routing: list warp accounts on key mismatch: %w", werr)
	}
	return firstErr
}

// ErrNeedsReentry 表示出站凭据因密钥变更无法解密。
var ErrNeedsReentry = errors.New("outbound credentials need re-entry")
