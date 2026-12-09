package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func validateSS2022Inbound(tag, listen string, port int, rawSettings json.RawMessage, existing *store.Inbound) (string, string, int, string, string) {
	var ssSettings wire.SS2022Settings
	trimmed := bytes.TrimSpace(rawSettings)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", 0, "bad_request", "ss2022 settings with method is required"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ssSettings); err != nil {
		return "", "", 0, "bad_request", fmt.Sprintf("invalid ss2022 settings: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "", 0, "bad_request", "invalid ss2022 settings: trailing data"
	}

	if errCode, errMsg := validateShadowTLSSettings(&ssSettings.ShadowTLS); errCode != "" {
		return "", "", 0, errCode, errMsg
	}

	if ssSettings.Method == "2022-blake3-chacha20-poly1305" {
		// chacha20 不支持多用户 EIH，改用端口范围逐用户独占端口，入站 port 固定存为 0。
		if ssSettings.PortRangeStart < 1 || ssSettings.PortRangeEnd > 65535 || ssSettings.PortRangeStart > ssSettings.PortRangeEnd {
			return "", "", 0, "bad_request", "port_range_start and port_range_end must satisfy 1 <= start <= end <= 65535 for chacha20"
		}
		ssSettings.ServerKey = ""
		normalized, _ := json.Marshal(ssSettings)
		return tag, listen, 0, "", string(normalized)
	}

	if port < 1 || port > 65535 {
		return "", "", 0, "bad_request", "port must be between 1 and 65535"
	}
	if ssSettings.PortRangeStart != 0 || ssSettings.PortRangeEnd != 0 {
		return "", "", 0, "bad_request", "port_range_start and port_range_end must be 0 for aes methods"
	}
	wantLen, err := configbuild.SS2022KeySize(ssSettings.Method)
	if err != nil {
		return "", "", 0, "method_not_supported", "method must be 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, or 2022-blake3-chacha20-poly1305"
	}

	var oldSS wire.SS2022Settings
	hasOldSS := existing != nil && existing.Protocol == wire.ProtoSS2022 && json.Unmarshal([]byte(existing.SettingsJSON), &oldSS) == nil

	if ssSettings.ServerKey == "" {
		if hasOldSS && oldSS.Method == ssSettings.Method && oldSS.ServerKey != "" {
			ssSettings.ServerKey = oldSS.ServerKey
		} else {
			rawKey := make([]byte, wantLen)
			if _, err := rand.Read(rawKey); err != nil {
				return "", "", 0, "internal_error", "failed to generate server_key"
			}
			ssSettings.ServerKey = base64.StdEncoding.EncodeToString(rawKey)
		}
	} else {
		decoded, err := base64.StdEncoding.DecodeString(ssSettings.ServerKey)
		if err != nil {
			return "", "", 0, "bad_request", "server_key must be valid base64"
		}
		if len(decoded) != wantLen {
			return "", "", 0, "bad_request", fmt.Sprintf("server_key must be %d bytes for %s", wantLen, ssSettings.Method)
		}
	}

	normalized, _ := json.Marshal(ssSettings)
	return tag, listen, port, "", string(normalized)
}
