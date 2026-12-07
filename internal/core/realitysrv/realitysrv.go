// Package realitysrv 封装基于 github.com/xtls/reality 的服务端握手逻辑，供 AnyTLS 等协议共用。
package realitysrv

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/xtls/reality"

	"zproxy/internal/wire"
)

const (
	defaultDialTimeout      = 10 * time.Second
	defaultHandshakeTimeout = 15 * time.Second
)

// NewServerConfig 将 wire.RealitySettings 转换为 *reality.Config。
func NewServerConfig(rs wire.RealitySettings) (*reality.Config, error) {
	if rs.Dest == "" {
		return nil, errors.New("realitysrv: dest is required")
	}
	if len(rs.ServerNames) == 0 {
		return nil, errors.New("realitysrv: server_names is required")
	}
	privBytes, err := base64.RawURLEncoding.DecodeString(rs.PrivateKey)
	if err != nil || len(privBytes) != 32 {
		return nil, errors.New("realitysrv: invalid private_key")
	}

	serverNames := make(map[string]bool, len(rs.ServerNames))
	for _, sn := range rs.ServerNames {
		serverNames[sn] = true
	}

	shortIDs := make(map[[8]byte]bool, len(rs.ShortIDs))
	if len(rs.ShortIDs) == 0 {
		shortIDs[[8]byte{}] = true
	} else {
		for _, sid := range rs.ShortIDs {
			b, err := hex.DecodeString(sid)
			if err != nil || len(b) > 8 {
				return nil, fmt.Errorf("realitysrv: invalid short_id %q", sid)
			}
			var fixed [8]byte
			copy(fixed[:], b)
			shortIDs[fixed] = true
		}
	}

	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	return &reality.Config{
		DialContext:            dialer.DialContext,
		Type:                   "tcp",
		Dest:                   rs.Dest,
		ServerNames:            serverNames,
		PrivateKey:             privBytes,
		MaxTimeDiff:            time.Minute,
		ShortIds:               shortIDs,
		SessionTicketsDisabled: true,
	}, nil
}

// Prepare 按 xtls/reality 要求在启动监听前初始化后握手记录长度检测。
func Prepare(cfg *reality.Config) {
	if cfg != nil {
		reality.DetectPostHandshakeRecordsLens(cfg)
	}
}

// Handshake 在单条 TCP 连接上执行 REALITY 服务端握手。
// 校验失败时 xtls/reality 会自动回落到 Dest 并在回落结束后返回非 nil 错误，上层直接关闭即可且不计流量。
func Handshake(ctx context.Context, raw net.Conn, cfg *reality.Config) (net.Conn, error) {
	hsCtx, cancel := context.WithTimeout(ctx, defaultHandshakeTimeout)
	defer cancel()
	return reality.Server(hsCtx, raw, cfg)
}
