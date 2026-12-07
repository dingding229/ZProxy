package xray

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	"zproxy/internal/wire"
)

type parsedVLESSDecryption struct {
	keys        string
	xorMode     uint32
	secondsFrom int64
	secondsTo   int64
	padding     string
}

// parseVLESSDecryption parses Xray's dot-separated VLESS Encryption server string
// (e.g. "mlkem768x25519plus.native.600s.<base64url_key>") into vless/inbound protobuf fields.
func parseVLESSDecryption(raw string) (parsedVLESSDecryption, error) {
	s := strings.Split(raw, ".")
	if len(s) < 4 || s[0] != "mlkem768x25519plus" {
		return parsedVLESSDecryption{}, fmt.Errorf("invalid vless decryption format")
	}
	var out parsedVLESSDecryption
	switch s[1] {
	case "native":
		out.xorMode = 0
	case "xorpub":
		out.xorMode = 1
	case "random":
		out.xorMode = 2
	default:
		return parsedVLESSDecryption{}, fmt.Errorf("unsupported vless decryption mode %q", s[1])
	}

	t := strings.SplitN(strings.TrimSuffix(s[2], "s"), "-", 2)
	secFrom, err := strconv.Atoi(t[0])
	if err != nil {
		return parsedVLESSDecryption{}, fmt.Errorf("invalid vless decryption ticket duration %q", s[2])
	}
	out.secondsFrom = int64(secFrom)
	if len(t) == 2 {
		secTo, err := strconv.Atoi(t[1])
		if err != nil {
			return parsedVLESSDecryption{}, fmt.Errorf("invalid vless decryption ticket range %q", s[2])
		}
		out.secondsTo = int64(secTo)
	}

	var paddingParts, keyParts []string
	for _, r := range s[3:] {
		if len(r) < 20 {
			if len(keyParts) > 0 {
				return parsedVLESSDecryption{}, fmt.Errorf("invalid vless decryption: padding after key")
			}
			paddingParts = append(paddingParts, r)
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(r)
		if err != nil || (len(b) != 32 && len(b) != 64) {
			return parsedVLESSDecryption{}, fmt.Errorf("invalid vless decryption key segment")
		}
		keyParts = append(keyParts, r)
	}
	if len(keyParts) == 0 {
		return parsedVLESSDecryption{}, fmt.Errorf("vless decryption missing server key")
	}
	out.padding = strings.Join(paddingParts, ".")
	out.keys = strings.Join(keyParts, ".")
	return out, nil
}

// buildSplitHTTPConfig converts wire.TransportSettings into Xray's splithttp.Config,
// supporting all 4 XHTTP modes (auto | packet-up | stream-up | stream-one) and server-side extra fields.
// It also returns whether loopback-trusted PROXY protocol reception should be enabled.
func buildSplitHTTPConfig(tr wire.TransportSettings) (*splithttp.Config, bool, error) {
	mode := tr.Mode
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "auto", "packet-up", "stream-up", "stream-one":
	default:
		return nil, false, fmt.Errorf("unsupported xhttp mode %q", mode)
	}

	path := tr.Path
	if path == "" {
		path = "/"
	}

	cfg := &splithttp.Config{
		Host: tr.Host,
		Path: path,
		Mode: mode,
	}

	if len(tr.Extra) == 0 || string(tr.Extra) == "null" {
		return cfg, false, nil
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(tr.Extra, &rawMap); err != nil {
		return nil, false, fmt.Errorf("invalid xhttp extra JSON object: %w", err)
	}
	if _, hasDL := rawMap["downloadSettings"]; hasDL {
		return nil, false, fmt.Errorf("xhttp extra must not contain client-only downloadSettings")
	}

	var ex struct {
		Headers              map[string]string `json:"headers"`
		XPaddingBytes        *xhttpRange       `json:"xPaddingBytes"`
		XPaddingObfsMode     bool              `json:"xPaddingObfsMode"`
		XPaddingKey          string            `json:"xPaddingKey"`
		XPaddingHeader       string            `json:"xPaddingHeader"`
		XPaddingPlacement    string            `json:"xPaddingPlacement"`
		XPaddingMethod       string            `json:"xPaddingMethod"`
		UplinkHTTPMethod     string            `json:"uplinkHTTPMethod"`
		SessionPlacement     string            `json:"sessionPlacement"`
		SessionKey           string            `json:"sessionKey"`
		SeqPlacement         string            `json:"seqPlacement"`
		SeqKey               string            `json:"seqKey"`
		UplinkDataPlacement  string            `json:"uplinkDataPlacement"`
		UplinkDataKey        string            `json:"uplinkDataKey"`
		UplinkChunkSize      *xhttpRange       `json:"uplinkChunkSize"`
		NoGRPCHeader         bool              `json:"noGRPCHeader"`
		NoSSEHeader          bool              `json:"noSSEHeader"`
		ScMaxEachPostBytes   *xhttpRange       `json:"scMaxEachPostBytes"`
		ScMinPostsIntervalMs *xhttpRange       `json:"scMinPostsIntervalMs"`
		ScMaxBufferedPosts   int64             `json:"scMaxBufferedPosts"`
		ScStreamUpServerSecs *xhttpRange       `json:"scStreamUpServerSecs"`
		ServerMaxHeaderBytes int32             `json:"serverMaxHeaderBytes"`
		AcceptProxyProtocol  bool              `json:"acceptProxyProtocol"`
	}
	if err := json.Unmarshal(tr.Extra, &ex); err != nil {
		return nil, false, fmt.Errorf("parse xhttp extra: %w", err)
	}

	cfg.Headers = ex.Headers
	cfg.XPaddingBytes = ex.XPaddingBytes.toProto()
	cfg.XPaddingObfsMode = ex.XPaddingObfsMode
	cfg.XPaddingKey = ex.XPaddingKey
	cfg.XPaddingHeader = ex.XPaddingHeader
	cfg.XPaddingPlacement = ex.XPaddingPlacement
	cfg.XPaddingMethod = ex.XPaddingMethod
	cfg.UplinkHTTPMethod = ex.UplinkHTTPMethod
	cfg.SessionIDPlacement = ex.SessionPlacement
	cfg.SessionIDKey = ex.SessionKey
	cfg.SeqPlacement = ex.SeqPlacement
	cfg.SeqKey = ex.SeqKey
	cfg.UplinkDataPlacement = ex.UplinkDataPlacement
	cfg.UplinkDataKey = ex.UplinkDataKey
	cfg.UplinkChunkSize = ex.UplinkChunkSize.toProto()
	cfg.NoGRPCHeader = ex.NoGRPCHeader
	cfg.NoSSEHeader = ex.NoSSEHeader
	cfg.ScMaxEachPostBytes = ex.ScMaxEachPostBytes.toProto()
	cfg.ScMinPostsIntervalMs = ex.ScMinPostsIntervalMs.toProto()
	cfg.ScMaxBufferedPosts = ex.ScMaxBufferedPosts
	cfg.ScStreamUpServerSecs = ex.ScStreamUpServerSecs.toProto()
	cfg.ServerMaxHeaderBytes = ex.ServerMaxHeaderBytes
	return cfg, ex.AcceptProxyProtocol, nil
}

// xhttpRange accepts Xray's Int32Range JSON formats: 100, "100", "100-1000", or {"from":100,"to":1000}.
type xhttpRange struct {
	From int32 `json:"from"`
	To   int32 `json:"to"`
}

func (r *xhttpRange) UnmarshalJSON(b []byte) error {
	var n int32
	if err := json.Unmarshal(b, &n); err == nil {
		r.From, r.To = n, n
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		parts := strings.SplitN(strings.TrimSpace(s), "-", 2)
		v1, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 32)
		if err != nil {
			return fmt.Errorf("invalid range %q", s)
		}
		v2 := v1
		if len(parts) == 2 {
			v2, err = strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 32)
			if err != nil {
				return fmt.Errorf("invalid range %q", s)
			}
		}
		r.From, r.To = int32(v1), int32(v2)
		return nil
	}
	type alias xhttpRange
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*r = xhttpRange(a)
	return nil
}

func (r *xhttpRange) toProto() *splithttp.RangeConfig {
	if r == nil {
		return nil
	}
	return &splithttp.RangeConfig{From: r.From, To: r.To}
}

// buildVLESSFallbacks converts wire.FallbackRule entries into Xray vless/inbound.Fallback rules.
// Only loopback TCP destinations and xver in {0, 1, 2} are permitted.
func buildVLESSFallbacks(rules []wire.FallbackRule) ([]*vlessinbound.Fallback, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]*vlessinbound.Fallback, 0, len(rules))
	for i, r := range rules {
		if r.Xver < 0 || r.Xver > 2 {
			return nil, fmt.Errorf("fallbacks[%d]: invalid xver %d (must be 0, 1, or 2)", i, r.Xver)
		}
		dest := strings.TrimSpace(r.Dest)
		host, portStr, err := net.SplitHostPort(dest)
		if err != nil {
			return nil, fmt.Errorf("fallbacks[%d]: invalid dest %q: %w", i, r.Dest, err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.IsLoopback() {
			return nil, fmt.Errorf("fallbacks[%d]: dest %q must be loopback", i, r.Dest)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("fallbacks[%d]: invalid port in dest %q", i, r.Dest)
		}
		out = append(out, &vlessinbound.Fallback{
			Name: strings.TrimSpace(r.Name),
			Alpn: strings.TrimSpace(r.ALPN),
			Path: strings.TrimSpace(r.Path),
			Type: "tcp",
			Dest: net.JoinHostPort(addr.String(), strconv.Itoa(p)),
			Xver: uint64(r.Xver),
		})
	}
	return out, nil
}
