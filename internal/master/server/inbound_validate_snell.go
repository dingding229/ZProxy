package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func validateSnellInbound(tag, listen string, _ int, rawSettings json.RawMessage, _ *store.Inbound) (string, string, int, string, string) {
	var ss wire.SnellSettings
	trimmed := bytes.TrimSpace(rawSettings)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", 0, "bad_request", "snell settings are required"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ss); err != nil {
		return "", "", 0, "bad_request", fmt.Sprintf("invalid snell settings: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "", 0, "bad_request", "invalid snell settings: trailing data"
	}

	if ss.Version == 0 {
		ss.Version = 6
	}
	switch ss.Version {
	case 4, 5, 6:
	default:
		return "", "", 0, "bad_request", "snell version must be 4, 5, or 6"
	}

	ss.Obfs = strings.TrimSpace(strings.ToLower(ss.Obfs))
	if ss.Obfs == "" {
		ss.Obfs = "off"
	}
	switch ss.Obfs {
	case "off", "http", "tls":
	default:
		return "", "", 0, "bad_request", "snell obfs must be off, http, or tls"
	}

	ss.Mode = strings.TrimSpace(strings.ToLower(ss.Mode))
	if ss.Version == 6 {
		if ss.Mode == "" {
			ss.Mode = "default"
		}
		switch ss.Mode {
		case "default", "unshaped", "unsafe-raw":
		default:
			return "", "", 0, "bad_request", "snell v6 mode must be default, unshaped, or unsafe-raw"
		}
	} else {
		if ss.Mode != "" && ss.Mode != "default" {
			return "", "", 0, "bad_request", "snell mode is only supported for version 6"
		}
		ss.Mode = ""
	}

	if errCode, errMsg := validateShadowTLSSettings(&ss.ShadowTLS); errCode != "" {
		return "", "", 0, errCode, errMsg
	}
	if ss.ShadowTLS != nil && ss.ShadowTLS.Enabled && ss.Version != 6 && ss.Obfs != "off" {
		return "", "", 0, "bad_request", "snell obfs must be off when shadowtls is enabled"
	}

	if ss.PortRangeStart < 1024 || ss.PortRangeEnd > 65535 || ss.PortRangeStart > ss.PortRangeEnd {
		return "", "", 0, "bad_request", "port_range_start and port_range_end must satisfy 1024 <= start <= end <= 65535"
	}

	normalized, _ := json.Marshal(ss)
	return tag, listen, 0, "", string(normalized)
}
