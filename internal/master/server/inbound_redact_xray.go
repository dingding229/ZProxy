package server

import (
	"encoding/json"
	"net/netip"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func redactSecuritySettings(sec *wire.SecuritySettings, includePrivateKey bool) (pubKey string, certInfo *certInfoDTO) {
	if sec == nil {
		return "", nil
	}
	switch sec.Type {
	case "tls":
		certInfo = parseCertInfo(sec.CertPEM)
		sec.KeyPEM = "" // never returned in any response
	case "reality":
		if sec.Reality != nil {
			if pk, err := deriveRealityPublicKey(sec.Reality.PrivateKey); err == nil {
				pubKey = pk
			}
			sec.Reality.SelfKeyPEM = "" // never returned in any response
			if !includePrivateKey {
				sec.Reality.PrivateKey = ""
			}
		}
	}
	return pubKey, certInfo
}

func isLoopbackListen(listen string) bool {
	listen = strings.TrimSpace(listen)
	if strings.EqualFold(listen, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(listen); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func redactXrayInboundDTO(protocol, listen string, raw json.RawMessage, includePrivateKey bool) (json.RawMessage, string, string, *certInfoDTO, []string, bool) {
	certID := store.ExtractCertIDFromSettings(protocol, string(raw))
	tlsServerName := store.ExtractTLSServerNameFromSettings(protocol, string(raw))
	switch protocol {
	case wire.ProtoVLESS:
		var vs wire.VLESSSettings
		if err := json.Unmarshal(raw, &vs); err != nil {
			return raw, "", "", nil, nil, true
		}
		pubKey, certInfo := redactSecuritySettings(&vs.Security, includePrivateKey)
		var vlessEnc string
		if vs.Decryption != "" && vs.Decryption != "none" {
			if includePrivateKey {
				if enc, err := DeriveVLESSEncryption(vs.Decryption); err == nil {
					vlessEnc = enc
				}
			} else {
				vs.Decryption = ""
			}
		}
		var warnings []string
		if vs.Transport.Type == "xhttp" && vs.Security.Type == "none" && !isLoopbackListen(listen) {
			warnings = append(warnings, "明文 XHTTP 入站建议仅监听回环地址（如 127.0.0.1），并放在反代或 CDN 后面")
		}
		if b, err := json.Marshal(vs); err == nil {
			if certID > 0 {
				b = json.RawMessage(injectCertID(protocol, string(b), certID))
			}
			if tlsServerName != "" && vs.Security.Type == "tls" {
				b = json.RawMessage(injectTLSServerName(protocol, string(b), tlsServerName))
			}
			return b, pubKey, vlessEnc, certInfo, warnings, true
		}
		return raw, pubKey, vlessEnc, certInfo, warnings, true

	case wire.ProtoTrojan:
		var ts wire.TrojanSettings
		if err := json.Unmarshal(raw, &ts); err != nil {
			return raw, "", "", nil, nil, true
		}
		pubKey, certInfo := redactSecuritySettings(&ts.Security, includePrivateKey)
		if b, err := json.Marshal(ts); err == nil {
			if certID > 0 {
				b = json.RawMessage(injectCertID(protocol, string(b), certID))
			}
			if tlsServerName != "" && (ts.Security.Type == "tls" || ts.Security.Type == "") {
				b = json.RawMessage(injectTLSServerName(protocol, string(b), tlsServerName))
			}
			return b, pubKey, "", certInfo, nil, true
		}
		return raw, pubKey, "", certInfo, nil, true

	case wire.ProtoVMess:
		var ms wire.VMessSettings
		if err := json.Unmarshal(raw, &ms); err != nil {
			return raw, "", "", nil, nil, true
		}
		pubKey, certInfo := redactSecuritySettings(&ms.Security, includePrivateKey)
		if b, err := json.Marshal(ms); err == nil {
			if certID > 0 {
				b = json.RawMessage(injectCertID(protocol, string(b), certID))
			}
			if tlsServerName != "" && ms.Security.Type == "tls" {
				b = json.RawMessage(injectTLSServerName(protocol, string(b), tlsServerName))
			}
			return b, pubKey, "", certInfo, nil, true
		}
		return raw, pubKey, "", certInfo, nil, true

	case wire.ProtoShadowsocks:
		return raw, "", "", nil, nil, true

	default:
		return raw, "", "", nil, nil, false
	}
}

func auditRedactXrayInbound(protocol, settingsJSON string, detail map[string]any) {
	if !isXrayProtocol(protocol) {
		return
	}
	var holder struct {
		Decryption string                `json:"decryption"`
		Security   wire.SecuritySettings `json:"security"`
	}
	if err := json.Unmarshal([]byte(settingsJSON), &holder); err != nil {
		return
	}
	if holder.Decryption != "" && holder.Decryption != "none" {
		detail["decryption"] = "***"
	}
	switch holder.Security.Type {
	case "tls":
		detail["key_pem"] = "***"
	case "reality":
		detail["private_key"] = "***"
	}
}
