package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"zproxy/internal/core/proto/socks5"
)

type socks5InboundSettings struct {
	UDP                  bool `json:"udp"`
	UDPPort              int  `json:"udp_port,omitempty"`
	UDPFallbackPortStart int  `json:"udp_fallback_port_start,omitempty"`
	UDPFallbackPortEnd   int  `json:"udp_fallback_port_end,omitempty"`
}

func validateSocks5Inbound(tag, listen string, port int, rawSettings json.RawMessage) (string, string, int, string, string) {
	var s socks5InboundSettings
	trimmed := bytes.TrimSpace(rawSettings)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid socks5 settings: %v", err)
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return "", "", 0, "bad_request", "invalid socks5 settings: trailing data"
		}
	}

	if !s.UDP {
		// 关闭 UDP 时清空关联的 UDP 端口与歧义回退范围，避免残留端口占用。
		s.UDPPort = 0
		s.UDPFallbackPortStart = 0
		s.UDPFallbackPortEnd = 0
		normalized, _ := json.Marshal(s)
		return tag, listen, port, "", string(normalized)
	}

	if s.UDPPort != 0 && (s.UDPPort < 1 || s.UDPPort > 65535) {
		return "", "", 0, "bad_request", "udp_port must be between 1 and 65535"
	}
	primaryUDP := port
	if s.UDPPort > 0 {
		primaryUDP = s.UDPPort
	}

	if s.UDPFallbackPortStart != 0 || s.UDPFallbackPortEnd != 0 {
		if s.UDPFallbackPortStart < 1024 || s.UDPFallbackPortEnd > 65535 || s.UDPFallbackPortEnd < s.UDPFallbackPortStart {
			return "", "", 0, "bad_request", "udp_fallback_port_start and udp_fallback_port_end must satisfy 1024 <= start <= end <= 65535"
		}
		if span := s.UDPFallbackPortEnd - s.UDPFallbackPortStart + 1; span > socks5.MaxUDPFallbackPortSpan {
			return "", "", 0, "bad_request", fmt.Sprintf("udp_fallback_port range span must be <= %d", socks5.MaxUDPFallbackPortSpan)
		}
		if primaryUDP >= s.UDPFallbackPortStart && primaryUDP <= s.UDPFallbackPortEnd {
			return "", "", 0, "bad_request", "udp_fallback_port range must not overlap primary udp port"
		}
	}

	normalized, _ := json.Marshal(s)
	return tag, listen, port, "", string(normalized)
}
