package router

import (
	"bytes"
	"context"
	"net"
	"sync"
	"time"

	xraybt "github.com/xtls/xray-core/common/protocol/bittorrent"
	xrayhttp "github.com/xtls/xray-core/common/protocol/http"
	xrayquic "github.com/xtls/xray-core/common/protocol/quic"
	xraytls "github.com/xtls/xray-core/common/protocol/tls"

	"zproxy/internal/wire"
)

const (
	defaultSniffTimeout = 300 * time.Millisecond
	maxSniffPeekBytes   = 2048
)

var sniffBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxSniffPeekBytes)
		return &b
	},
}

var btTCPMagic = []byte("\x13BitTorrent protocol")

// SniffTCPPayload 对 TCP 首包载荷执行 TLS / HTTP / BitTorrent 嗅探（不依赖 Xray Instance）。
func SniffTCPPayload(data []byte) (proto string, domain string) {
	if len(data) == 0 {
		return "", ""
	}
	if h, err := xraytls.SniffTLS(data); err == nil {
		return wire.SniffTLS, h.Domain()
	}
	if h, err := xrayhttp.SniffHTTP(data, context.Background()); err == nil {
		return wire.SniffHTTP, h.Domain()
	}
	if bytes.HasPrefix(data, btTCPMagic) {
		return wire.SniffBitTorrent, ""
	}
	if _, err := xraybt.SniffBittorrent(data); err == nil {
		return wire.SniffBitTorrent, ""
	}
	return "", ""
}

// SniffUDPPayload 对 UDP 首包载荷执行 QUIC / BitTorrent 嗅探（不依赖 Xray Instance）。
func SniffUDPPayload(data []byte) (proto string, domain string) {
	if len(data) == 0 {
		return "", ""
	}
	if h, err := xrayquic.SniffQUIC(data); err == nil {
		return wire.SniffQUIC, h.Domain()
	}
	if _, err := xraybt.SniffUTP(data); err == nil {
		return wire.SniffBitTorrent, ""
	}
	// BitTorrent DHT bencode 报文快速识别（d1:ad2:id20: / d1:rd2:id20:）
	if bytes.HasPrefix(data, []byte("d1:ad2:id20:")) || bytes.HasPrefix(data, []byte("d1:rd2:id20:")) {
		return wire.SniffBitTorrent, ""
	}
	return "", ""
}

// PeekAndSniffTCP 在给定超时内读取 TCP 首包并尝试嗅探；
// 返回的 prefix 必须在建连后优先写往远端，随后对原始 conn 直接做双向转发以保留 Linux splice。
func PeekAndSniffTCP(conn net.Conn, timeout time.Duration) (prefix []byte, proto string, domain string) {
	prefix, proto, domain, _ = PeekAndSniffTCPWithErr(conn, timeout)
	return prefix, proto, domain
}

// PeekAndSniffTCPWithErr 与 PeekAndSniffTCP 相同，但会在非超时读取失败（如 EOF / 连接已断开）时返回错误，
// 使调用方能立即中止无效连接而不必再拨号远端。
func PeekAndSniffTCPWithErr(conn net.Conn, timeout time.Duration) (prefix []byte, proto string, domain string, err error) {
	if timeout <= 0 {
		timeout = defaultSniffTimeout
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	bp := sniffBufPool.Get().(*[]byte)
	buf := *bp
	n, rerr := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		prefix = make([]byte, n)
		copy(prefix, buf[:n])
		sniffBufPool.Put(bp)
		proto, domain = SniffTCPPayload(prefix)
		return prefix, proto, domain, nil
	}
	sniffBufPool.Put(bp)
	if rerr != nil {
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			return nil, "", "", nil
		}
		return nil, "", "", rerr
	}
	return nil, "", "", nil
}
