package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/core/proto/anytls"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func redactAnyTLSInboundDTO(settings json.RawMessage, includePrivateKey bool) (json.RawMessage, string, *certInfoDTO) {
	var as wire.AnyTLSSettings
	if err := json.Unmarshal(settings, &as); err != nil {
		return settings, "", nil
	}
	sec := as.Security
	if sec == "" {
		sec = "tls"
	}
	certID := store.ExtractCertIDFromSettings(wire.ProtoAnyTLS, string(settings))
	tlsServerName := store.ExtractTLSServerNameFromSettings(wire.ProtoAnyTLS, string(settings))
	if sec == "reality" && as.Reality != nil {
		var pubKey string
		if pk, err := deriveRealityPublicKey(as.Reality.PrivateKey); err == nil {
			pubKey = pk
		}
		as.Reality.SelfKeyPEM = "" // never returned in any response
		if !includePrivateKey {
			redacted := map[string]any{
				"security": "reality",
				"reality": map[string]any{
					"dest":         as.Reality.Dest,
					"server_names": as.Reality.ServerNames,
					"short_ids":    as.Reality.ShortIDs,
				},
			}
			if certID > 0 {
				redacted["cert_id"] = certID
			}
			if len(as.PaddingScheme) > 0 {
				redacted["padding_scheme"] = as.PaddingScheme
			}
			if b, err := json.Marshal(redacted); err == nil {
				return b, pubKey, nil
			}
		} else {
			if b, err := json.Marshal(as); err == nil {
				if certID > 0 {
					b = json.RawMessage(injectCertID(wire.ProtoAnyTLS, string(b), certID))
				}
				return b, pubKey, nil
			}
		}
		return settings, pubKey, nil
	}
	// TLS 模式：私钥在任何响应中都不回传，附带 cert_info。
	certInfo := parseCertInfo(as.CertPEM)
	redacted := map[string]any{}
	if certID > 0 {
		redacted["cert_id"] = certID
	} else {
		redacted["cert_pem"] = as.CertPEM
	}
	if as.Security != "" {
		redacted["security"] = as.Security
	}
	if tlsServerName != "" {
		redacted["server_name"] = tlsServerName
	}
	if len(as.PaddingScheme) > 0 {
		redacted["padding_scheme"] = as.PaddingScheme
	}
	if b, err := json.Marshal(redacted); err == nil {
		return b, "", certInfo
	}
	return settings, "", certInfo
}

func validateAnyTLSInbound(tag, listen string, port int, rawSettings json.RawMessage, existing *store.Inbound) (string, string, int, string, string) {
	stripped, certID, hasCertID, cerr := stripCertID(wire.ProtoAnyTLS, rawSettings)
	if cerr != nil {
		return "", "", 0, "bad_request", cerr.Error()
	}
	stripped, tlsServerName, snErr := stripTLSServerName(wire.ProtoAnyTLS, stripped)
	if snErr != nil {
		return "", "", 0, "bad_request", snErr.Error()
	}

	var as wire.AnyTLSSettings
	trimmed := bytes.TrimSpace(stripped)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", 0, "bad_request", "anytls settings are required"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&as); err != nil {
		return "", "", 0, "bad_request", fmt.Sprintf("invalid anytls settings: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "", 0, "bad_request", "invalid anytls settings: trailing data"
	}

	var oldAS wire.AnyTLSSettings
	hasOld := existing != nil && existing.Protocol == wire.ProtoAnyTLS && json.Unmarshal([]byte(existing.SettingsJSON), &oldAS) == nil

	as.Security = strings.ToLower(strings.TrimSpace(as.Security))
	sec := as.Security
	if sec == "" {
		sec = "tls"
	}

	switch sec {
	case "tls":
		as.Reality = nil
		as.CertPEM = strings.TrimSpace(as.CertPEM)
		as.KeyPEM = strings.TrimSpace(as.KeyPEM)

		if hasCertID {
			if as.CertPEM != "" || as.KeyPEM != "" {
				return "", "", 0, "bad_request", "cannot specify both cert_id and inline cert_pem/key_pem"
			}
			as.CertPEM = ""
			as.KeyPEM = ""
		} else {
			// 编辑入站时未提交新的 key_pem 则保留原值
			if as.KeyPEM == "" && hasOld {
				as.KeyPEM = strings.TrimSpace(oldAS.KeyPEM)
				if as.CertPEM == "" {
					as.CertPEM = strings.TrimSpace(oldAS.CertPEM)
				}
			}
			if as.CertPEM == "" || as.KeyPEM == "" {
				return "", "", 0, "bad_request", "cert_pem and key_pem (or cert_id) are required"
			}
			tlsCert, err := tls.X509KeyPair([]byte(as.CertPEM), []byte(as.KeyPEM))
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

	case "reality":
		as.CertPEM = ""
		as.KeyPEM = ""
		if as.Reality == nil {
			return "", "", 0, "bad_request", "reality settings are required when security=reality"
		}
		rs := as.Reality
		rs.SelfCertPEM = ""
		rs.SelfKeyPEM = ""
		rs.Dest = strings.TrimSpace(rs.Dest)
		if hasCertID {
			rs.Dest = ""
		} else {
			host, portStr, err := net.SplitHostPort(rs.Dest)
			if err != nil || host == "" {
				return "", "", 0, "bad_request", "reality.dest must be host:port"
			}
			dp, err := strconv.Atoi(portStr)
			if err != nil || dp < 1 || dp > 65535 {
				return "", "", 0, "bad_request", "reality.dest port must be between 1 and 65535"
			}
		}
		if len(rs.ServerNames) == 0 {
			return "", "", 0, "bad_request", "reality.server_names must not be empty"
		}
		cleanNames := make([]string, 0, len(rs.ServerNames))
		for _, sn := range rs.ServerNames {
			sn = strings.TrimSpace(sn)
			if len(sn) == 0 || len(sn) > 253 || !domainRegex.MatchString(sn) {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid reality.server_name %q", sn)
			}
			cleanNames = append(cleanNames, sn)
		}
		rs.ServerNames = cleanNames

		if len(rs.ShortIDs) > 8 {
			return "", "", 0, "bad_request", "reality.short_ids allows at most 8 entries"
		}
		if len(rs.ShortIDs) == 0 {
			rs.ShortIDs = []string{""}
		}
		cleanSIDs := make([]string, 0, len(rs.ShortIDs))
		for _, sid := range rs.ShortIDs {
			sid = strings.TrimSpace(sid)
			if len(sid) > 16 || len(sid)%2 != 0 {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid reality.short_id %q: must be even-length hex up to 16 chars", sid)
			}
			if _, err := hex.DecodeString(sid); err != nil {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid reality.short_id %q: must be valid hex", sid)
			}
			cleanSIDs = append(cleanSIDs, strings.ToLower(sid))
		}
		rs.ShortIDs = cleanSIDs

		rs.PrivateKey = strings.TrimSpace(rs.PrivateKey)
		if rs.PrivateKey == "" && hasOld && oldAS.Reality != nil {
			rs.PrivateKey = strings.TrimSpace(oldAS.Reality.PrivateKey)
		}
		if _, err := deriveRealityPublicKey(rs.PrivateKey); err != nil {
			return "", "", 0, "bad_request", "reality." + err.Error()
		}
		if errCode, errMsg := validateRealityDecoy(rs, hasCertID); errCode != "" {
			return "", "", 0, errCode, errMsg
		}

	default:
		return "", "", 0, "bad_request", fmt.Sprintf("anytls security must be tls or reality, got %q", as.Security)
	}

	if _, _, err := anytls.ValidatePaddingScheme(as.PaddingScheme); err != nil {
		return "", "", 0, "bad_request", err.Error()
	}

	normalized, _ := json.Marshal(as)
	outJSON := string(normalized)
	if (sec == "tls" || sec == "reality") && hasCertID {
		outJSON = injectCertID(wire.ProtoAnyTLS, outJSON, certID)
	}
	if sec == "tls" && tlsServerName != "" {
		outJSON = injectTLSServerName(wire.ProtoAnyTLS, outJSON, tlsServerName)
	}
	return tag, listen, port, "", outJSON
}
