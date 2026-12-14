package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func redactHysteria2InboundDTO(settings json.RawMessage) (json.RawMessage, *certInfoDTO) {
	var hs wire.Hysteria2Settings
	if err := json.Unmarshal(settings, &hs); err != nil {
		return settings, nil
	}
	certID := store.ExtractCertIDFromSettings(wire.ProtoHysteria2, string(settings))
	tlsServerName := store.ExtractTLSServerNameFromSettings(wire.ProtoHysteria2, string(settings))
	certInfo := parseCertInfo(hs.CertPEM)
	// Hysteria2 私钥在任何入站响应（列表/详情/创建/编辑）中都不回传。
	redacted := map[string]any{
		"udp": hs.UDP,
	}
	if certID > 0 {
		redacted["cert_id"] = certID
	} else {
		redacted["cert_pem"] = hs.CertPEM
	}
	if tlsServerName != "" {
		redacted["server_name"] = tlsServerName
	}
	if hs.ObfsPassword != "" {
		redacted["obfs_password"] = hs.ObfsPassword
	}
	if hs.UpMbps > 0 {
		redacted["up_mbps"] = hs.UpMbps
	}
	if hs.DownMbps > 0 {
		redacted["down_mbps"] = hs.DownMbps
	}
	if hs.IgnoreClientBandwidth {
		redacted["ignore_client_bandwidth"] = true
	}
	if hs.PortHopStart > 0 && hs.PortHopEnd > 0 {
		redacted["port_hop_start"] = hs.PortHopStart
		redacted["port_hop_end"] = hs.PortHopEnd
	}
	if b, err := json.Marshal(redacted); err == nil {
		return b, certInfo
	}
	return settings, certInfo
}

func validateHysteria2Inbound(tag, listen string, port int, rawSettings json.RawMessage, existing *store.Inbound) (string, string, int, string, string) {
	stripped, certID, hasCertID, cerr := stripCertID(wire.ProtoHysteria2, rawSettings)
	if cerr != nil {
		return "", "", 0, "bad_request", cerr.Error()
	}
	stripped, tlsServerName, snErr := stripTLSServerName(wire.ProtoHysteria2, stripped)
	if snErr != nil {
		return "", "", 0, "bad_request", snErr.Error()
	}
	var hs wire.Hysteria2Settings
	trimmed := bytes.TrimSpace(stripped)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", 0, "bad_request", "hysteria2 settings are required"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hs); err != nil {
		return "", "", 0, "bad_request", fmt.Sprintf("invalid hysteria2 settings: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "", 0, "bad_request", "invalid hysteria2 settings: trailing data"
	}

	hs.CertPEM = strings.TrimSpace(hs.CertPEM)
	hs.KeyPEM = strings.TrimSpace(hs.KeyPEM)

	if hasCertID {
		if hs.CertPEM != "" || hs.KeyPEM != "" {
			return "", "", 0, "bad_request", "cannot specify both cert_id and inline cert_pem/key_pem"
		}
		hs.CertPEM = ""
		hs.KeyPEM = ""
	} else {
		// 编辑入站时未提交新的 key_pem 则保留原值（与 AnyTLS 规则一致）。
		if hs.KeyPEM == "" && existing != nil && existing.Protocol == wire.ProtoHysteria2 {
			var oldHS wire.Hysteria2Settings
			if json.Unmarshal([]byte(existing.SettingsJSON), &oldHS) == nil {
				hs.KeyPEM = strings.TrimSpace(oldHS.KeyPEM)
				if hs.CertPEM == "" {
					hs.CertPEM = strings.TrimSpace(oldHS.CertPEM)
				}
			}
		}
		if hs.CertPEM == "" || hs.KeyPEM == "" {
			return "", "", 0, "bad_request", "cert_pem and key_pem (or cert_id) are required"
		}
		tlsCert, err := tls.X509KeyPair([]byte(hs.CertPEM), []byte(hs.KeyPEM))
		if err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid cert_pem/key_pem pair: %v", err)
		}
		if len(tlsCert.Certificate) == 0 {
			return "", "", 0, "bad_request", "cert_pem contains no certificate"
		}
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid x509 certificate: %v", err)
		}
		if time.Now().After(leaf.NotAfter) {
			return "", "", 0, "bad_request", "certificate has expired"
		}
	}

	if hs.ObfsPassword != "" && len(hs.ObfsPassword) < 4 {
		return "", "", 0, "bad_request", "obfs_password must be empty or at least 4 bytes"
	}
	if hs.UpMbps < 0 || hs.DownMbps < 0 {
		return "", "", 0, "bad_request", "up_mbps and down_mbps must be >= 0"
	}

	if hs.PortHopStart != 0 || hs.PortHopEnd != 0 {
		if hs.PortHopStart < 1024 || hs.PortHopEnd > 65535 || hs.PortHopStart > hs.PortHopEnd {
			return "", "", 0, "bad_request", "port_hop_start and port_hop_end must satisfy 1024 <= start <= end <= 65535"
		}
		if port >= hs.PortHopStart && port <= hs.PortHopEnd {
			return "", "", 0, "bad_request", "port hop range must not include inbound listen port"
		}
	}

	normalized, _ := json.Marshal(hs)
	outJSON := string(normalized)
	if hasCertID {
		outJSON = injectCertID(wire.ProtoHysteria2, outJSON, certID)
	}
	if tlsServerName != "" {
		outJSON = injectTLSServerName(wire.ProtoHysteria2, outJSON, tlsServerName)
	}
	return tag, listen, port, "", outJSON
}
