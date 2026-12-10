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
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func isXrayProtocol(protocol string) bool {
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess, wire.ProtoShadowsocks:
		return true
	default:
		return false
	}
}

func validateXrayInbound(tag, protocol, listen string, port int, rawSettings json.RawMessage, existing *store.Inbound) (string, string, int, string, string) {
	trimmed := bytes.TrimSpace(rawSettings)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", 0, "bad_request", fmt.Sprintf("%s settings are required", protocol)
	}

	switch protocol {
	case wire.ProtoVLESS:
		stripped, certID, hasCertID, cerr := stripCertID(protocol, trimmed)
		if cerr != nil {
			return "", "", 0, "bad_request", cerr.Error()
		}
		var vs wire.VLESSSettings
		if err := decodeStrictJSON(stripped, &vs); err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid vless settings: %v", err)
		}
		vs.Flow = strings.TrimSpace(vs.Flow)
		vs.Decryption = strings.TrimSpace(vs.Decryption)
		if vs.Decryption == "" {
			vs.Decryption = "none"
		}
		if vs.Transport.Type == "" {
			vs.Transport.Type = "tcp"
		}
		if vs.Security.Type == "" {
			vs.Security.Type = "none"
		}
		if vs.Transport.Type != "tcp" && vs.Transport.Type != "ws" && vs.Transport.Type != "grpc" && vs.Transport.Type != "xhttp" {
			return "", "", 0, "bad_request", fmt.Sprintf("unsupported vless transport %q", vs.Transport.Type)
		}
		if vs.Security.Type != "none" && vs.Security.Type != "tls" && vs.Security.Type != "reality" {
			return "", "", 0, "bad_request", fmt.Sprintf("unsupported vless security %q", vs.Security.Type)
		}
		// Combination matrix per protocol-contract.md §3
		if vs.Flow != "" && vs.Flow != "xtls-rprx-vision" {
			return "", "", 0, "bad_request", fmt.Sprintf("unsupported vless flow %q", vs.Flow)
		}
		if vs.Flow == "xtls-rprx-vision" {
			if vs.Transport.Type != "tcp" || (vs.Security.Type != "tls" && vs.Security.Type != "reality") {
				return "", "", 0, "bad_request", "xtls-rprx-vision is only allowed with tcp + tls/reality"
			}
		}
		if vs.Decryption != "none" {
			if (vs.Transport.Type != "tcp" && vs.Transport.Type != "xhttp") || vs.Security.Type != "none" {
				return "", "", 0, "bad_request", "vless encryption (decryption != none) is only allowed with tcp or xhttp + security=none"
			}
			if _, err := DeriveVLESSEncryption(vs.Decryption); err != nil {
				return "", "", 0, "bad_request", err.Error()
			}
		}
		if vs.Security.Type == "reality" && vs.Transport.Type != "tcp" && vs.Transport.Type != "grpc" && vs.Transport.Type != "xhttp" {
			return "", "", 0, "bad_request", "reality is only allowed with tcp, grpc, or xhttp transport"
		}
		if vs.Transport.Type == "ws" && vs.Security.Type != "none" && vs.Security.Type != "tls" {
			return "", "", 0, "bad_request", "ws transport only allows none or tls security"
		}

		if errCode, errMsg := validateTransport(&vs.Transport); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		var oldSec *wire.SecuritySettings
		if existing != nil && existing.Protocol == wire.ProtoVLESS {
			var oldVS wire.VLESSSettings
			if json.Unmarshal([]byte(existing.SettingsJSON), &oldVS) == nil {
				oldSec = &oldVS.Security
			}
		}
		if errCode, errMsg := validateSecurity(&vs.Security, oldSec, hasCertID); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		if errCode, errMsg := validateVLESSFallbacks(&vs); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		normalized, _ := json.Marshal(vs)
		out := string(normalized)
		if hasCertID && (vs.Security.Type == "tls" || vs.Security.Type == "reality") {
			out = injectCertID(protocol, out, certID)
		}
		return tag, listen, port, "", out

	case wire.ProtoTrojan:
		stripped, certID, hasCertID, cerr := stripCertID(protocol, trimmed)
		if cerr != nil {
			return "", "", 0, "bad_request", cerr.Error()
		}
		var ts wire.TrojanSettings
		if err := decodeStrictJSON(stripped, &ts); err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid trojan settings: %v", err)
		}
		if ts.Transport.Type == "" {
			ts.Transport.Type = "tcp"
		}
		if ts.Transport.Type != "tcp" && ts.Transport.Type != "grpc" {
			return "", "", 0, "bad_request", fmt.Sprintf("unsupported trojan transport %q: must be tcp or grpc", ts.Transport.Type)
		}
		if ts.Security.Type != "tls" && ts.Security.Type != "reality" {
			return "", "", 0, "bad_request", "trojan security must be tls or reality"
		}
		if errCode, errMsg := validateTransport(&ts.Transport); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		var oldSec *wire.SecuritySettings
		if existing != nil && existing.Protocol == wire.ProtoTrojan {
			var oldTS wire.TrojanSettings
			if json.Unmarshal([]byte(existing.SettingsJSON), &oldTS) == nil {
				oldSec = &oldTS.Security
			}
		}
		if errCode, errMsg := validateSecurity(&ts.Security, oldSec, hasCertID); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		normalized, _ := json.Marshal(ts)
		out := string(normalized)
		if hasCertID && (ts.Security.Type == "tls" || ts.Security.Type == "reality") {
			out = injectCertID(protocol, out, certID)
		}
		return tag, listen, port, "", out

	case wire.ProtoVMess:
		stripped, certID, hasCertID, cerr := stripCertID(protocol, trimmed)
		if cerr != nil {
			return "", "", 0, "bad_request", cerr.Error()
		}
		var ms wire.VMessSettings
		if err := decodeStrictJSON(stripped, &ms); err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid vmess settings: %v", err)
		}
		if ms.Transport.Type == "" {
			ms.Transport.Type = "tcp"
		}
		if ms.Security.Type == "" {
			ms.Security.Type = "none"
		}
		if ms.Transport.Type != "tcp" && ms.Transport.Type != "ws" {
			return "", "", 0, "bad_request", fmt.Sprintf("unsupported vmess transport %q: must be tcp or ws", ms.Transport.Type)
		}
		if ms.Security.Type != "none" && ms.Security.Type != "tls" {
			return "", "", 0, "bad_request", "vmess security must be none or tls"
		}
		if errCode, errMsg := validateTransport(&ms.Transport); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		var oldSec *wire.SecuritySettings
		if existing != nil && existing.Protocol == wire.ProtoVMess {
			var oldMS wire.VMessSettings
			if json.Unmarshal([]byte(existing.SettingsJSON), &oldMS) == nil {
				oldSec = &oldMS.Security
			}
		}
		if errCode, errMsg := validateSecurity(&ms.Security, oldSec, hasCertID); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		normalized, _ := json.Marshal(ms)
		out := string(normalized)
		if hasCertID && (ms.Security.Type == "tls" || ms.Security.Type == "reality") {
			out = injectCertID(protocol, out, certID)
		}
		return tag, listen, port, "", out

	case wire.ProtoShadowsocks:
		var ss wire.ShadowsocksSettings
		if err := decodeStrictJSON(trimmed, &ss); err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid shadowsocks settings: %v", err)
		}
		ss.Method = strings.TrimSpace(ss.Method)
		switch ss.Method {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305":
		default:
			return "", "", 0, "method_not_supported", "method must be aes-128-gcm, aes-256-gcm, or chacha20-ietf-poly1305"
		}
		if errCode, errMsg := validateShadowTLSSettings(&ss.ShadowTLS); errCode != "" {
			return "", "", 0, errCode, errMsg
		}
		normalized, _ := json.Marshal(ss)
		return tag, listen, port, "", string(normalized)

	default:
		return "", "", 0, "protocol_not_supported", fmt.Sprintf("protocol %q is not supported", protocol)
	}
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func validateTransport(t *wire.TransportSettings) (string, string) {
	t.Type = strings.TrimSpace(t.Type)
	t.Path = strings.TrimSpace(t.Path)
	t.Host = strings.TrimSpace(t.Host)
	t.ServiceName = strings.TrimSpace(t.ServiceName)
	t.Mode = strings.TrimSpace(t.Mode)

	switch t.Type {
	case "tcp":
		t.Path = ""
		t.Host = ""
		t.ServiceName = ""
		t.Mode = ""
		t.Extra = nil
		return "", ""
	case "ws":
		t.ServiceName = ""
		t.Mode = ""
		t.Extra = nil
		if t.Path == "" {
			t.Path = "/"
		}
		if !strings.HasPrefix(t.Path, "/") {
			return "bad_request", "ws path must start with '/'"
		}
		return "", ""
	case "grpc":
		t.Path = ""
		t.Host = ""
		t.Mode = ""
		t.Extra = nil
		if t.ServiceName == "" {
			return "bad_request", "grpc service_name is required"
		}
		if len(t.ServiceName) > 128 || strings.ContainsAny(t.ServiceName, " \t\r\n/") {
			return "bad_request", "invalid grpc service_name"
		}
		return "", ""
	case "xhttp":
		t.ServiceName = ""
		if t.Path == "" {
			t.Path = "/"
		}
		if !strings.HasPrefix(t.Path, "/") {
			return "bad_request", "xhttp path must start with '/'"
		}
		if t.Mode == "" {
			t.Mode = "auto"
		}
		switch t.Mode {
		case "auto", "packet-up", "stream-up", "stream-one":
		default:
			return "bad_request", fmt.Sprintf("unsupported xhttp mode %q: must be auto, packet-up, stream-up, or stream-one", t.Mode)
		}
		trimmedExtra := bytes.TrimSpace(t.Extra)
		if len(trimmedExtra) == 0 || bytes.Equal(trimmedExtra, []byte("null")) {
			t.Extra = nil
		} else {
			var extraObj map[string]json.RawMessage
			if err := json.Unmarshal(trimmedExtra, &extraObj); err != nil || extraObj == nil {
				return "bad_request", "xhttp extra must be a valid JSON object"
			}
			for k := range extraObj {
				if strings.EqualFold(k, "downloadSettings") {
					return "bad_request", "xhttp extra must not contain downloadSettings (client-only parameter)"
				}
			}
			t.Extra = trimmedExtra
		}
		return "", ""
	default:
		return "bad_request", fmt.Sprintf("unsupported transport %q", t.Type)
	}
}

func validateSecurity(sec *wire.SecuritySettings, oldSec *wire.SecuritySettings, hasCertID bool) (string, string) {
	sec.Type = strings.TrimSpace(sec.Type)
	if hasCertID && sec.Type != "tls" && sec.Type != "reality" {
		return "bad_request", "security.cert_id is only allowed when security.type is tls or reality"
	}
	switch sec.Type {
	case "none":
		sec.CertPEM = ""
		sec.KeyPEM = ""
		sec.ALPN = nil
		sec.Reality = nil
		return "", ""

	case "tls":
		sec.Reality = nil
		sec.CertPEM = strings.TrimSpace(sec.CertPEM)
		sec.KeyPEM = strings.TrimSpace(sec.KeyPEM)
		if hasCertID {
			if sec.CertPEM != "" || sec.KeyPEM != "" {
				return "bad_request", "security.cert_id and inline cert_pem/key_pem are mutually exclusive"
			}
		} else {
			if sec.KeyPEM == "" && oldSec != nil && oldSec.Type == "tls" {
				sec.KeyPEM = strings.TrimSpace(oldSec.KeyPEM)
				if sec.CertPEM == "" {
					sec.CertPEM = strings.TrimSpace(oldSec.CertPEM)
				}
			}
			if sec.CertPEM == "" || sec.KeyPEM == "" {
				return "bad_request", "tls requires either cert_id or inline cert_pem and key_pem"
			}
			tlsCert, err := tls.X509KeyPair([]byte(sec.CertPEM), []byte(sec.KeyPEM))
			if err != nil {
				return "bad_request", fmt.Sprintf("invalid cert_pem/key_pem pair: %v", err)
			}
			if len(tlsCert.Certificate) == 0 {
				return "bad_request", "cert_pem contains no certificate"
			}
			leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
			if err != nil {
				return "bad_request", fmt.Sprintf("invalid x509 certificate: %v", err)
			}
			if time.Now().After(leaf.NotAfter) {
				return "bad_request", "certificate has expired"
			}
		}
		cleanALPN := make([]string, 0, len(sec.ALPN))
		for _, a := range sec.ALPN {
			a = strings.TrimSpace(a)
			if a != "" {
				cleanALPN = append(cleanALPN, a)
			}
		}
		if len(cleanALPN) > 0 {
			sec.ALPN = cleanALPN
		} else {
			sec.ALPN = nil
		}
		return "", ""

	case "reality":
		sec.CertPEM = ""
		sec.KeyPEM = ""
		sec.ALPN = nil
		if sec.Reality == nil {
			return "bad_request", "security.reality is required when security.type is reality"
		}
		r := sec.Reality
		// SelfCertPEM / SelfKeyPEM 仅由主控下发时通过 cert_id 解析，不接受前端内联提交。
		r.SelfCertPEM = ""
		r.SelfKeyPEM = ""
		r.Dest = strings.TrimSpace(r.Dest)
		if hasCertID {
			// 「偷自己」模式：使用本机诱饵站点，不要求填写 dest。
			r.Dest = ""
		} else {
			host, portStr, err := net.SplitHostPort(r.Dest)
			if err != nil || host == "" {
				return "bad_request", "reality.dest must be host:port"
			}
			dp, err := strconv.Atoi(portStr)
			if err != nil || dp < 1 || dp > 65535 {
				return "bad_request", "reality.dest port must be between 1 and 65535"
			}
		}
		if len(r.ServerNames) == 0 {
			return "bad_request", "reality.server_names must not be empty"
		}
		cleanNames := make([]string, 0, len(r.ServerNames))
		for _, sn := range r.ServerNames {
			sn = strings.TrimSpace(sn)
			if len(sn) == 0 || len(sn) > 253 || !domainRegex.MatchString(sn) {
				return "bad_request", fmt.Sprintf("invalid reality.server_name %q", sn)
			}
			cleanNames = append(cleanNames, sn)
		}
		r.ServerNames = cleanNames

		if len(r.ShortIDs) > 8 {
			return "bad_request", "reality.short_ids allows at most 8 entries"
		}
		if len(r.ShortIDs) == 0 {
			r.ShortIDs = []string{""}
		}
		cleanSIDs := make([]string, 0, len(r.ShortIDs))
		for _, sid := range r.ShortIDs {
			sid = strings.TrimSpace(sid)
			if len(sid) > 16 || len(sid)%2 != 0 {
				return "bad_request", fmt.Sprintf("invalid reality.short_id %q: must be even-length hex up to 16 chars", sid)
			}
			if _, err := hex.DecodeString(sid); err != nil {
				return "bad_request", fmt.Sprintf("invalid reality.short_id %q: must be valid hex", sid)
			}
			cleanSIDs = append(cleanSIDs, strings.ToLower(sid))
		}
		r.ShortIDs = cleanSIDs

		r.PrivateKey = strings.TrimSpace(r.PrivateKey)
		if r.PrivateKey == "" && oldSec != nil && oldSec.Type == "reality" && oldSec.Reality != nil {
			r.PrivateKey = strings.TrimSpace(oldSec.Reality.PrivateKey)
		}
		if _, err := deriveRealityPublicKey(r.PrivateKey); err != nil {
			return "bad_request", err.Error()
		}
		if errCode, errMsg := validateRealityDecoy(r, hasCertID); errCode != "" {
			return errCode, errMsg
		}
		return "", ""

	default:
		return "bad_request", fmt.Sprintf("unsupported security %q", sec.Type)
	}
}

// validateRealityDecoy 校验「偷自己」诱饵站点内容模式参数；非偷自己模式时清空诱饵字段。
func validateRealityDecoy(r *wire.RealitySettings, hasCertID bool) (string, string) {
	if !hasCertID {
		r.DecoyMode = ""
		r.DecoyStaticDir = ""
		r.DecoyUpstream = ""
		return "", ""
	}
	mode := strings.ToLower(strings.TrimSpace(r.DecoyMode))
	switch mode {
	case "", "default":
		r.DecoyMode = mode
		r.DecoyStaticDir = ""
		r.DecoyUpstream = ""
		return "", ""
	case "static":
		r.DecoyMode = "static"
		r.DecoyUpstream = ""
		dir := strings.TrimSpace(r.DecoyStaticDir)
		if dir == "" || !strings.HasPrefix(dir, "/") {
			return "bad_request", "reality.decoy_static_dir must be an absolute path starting with /"
		}
		if strings.ContainsRune(dir, 0) || strings.Contains(dir, "\\") {
			return "bad_request", "reality.decoy_static_dir contains invalid characters"
		}
		for _, seg := range strings.Split(dir, "/") {
			if seg == ".." {
				return "bad_request", "reality.decoy_static_dir must not contain '..'"
			}
		}
		r.DecoyStaticDir = filepath.Clean(dir)
		return "", ""
	case "proxy":
		r.DecoyMode = "proxy"
		r.DecoyStaticDir = ""
		raw := strings.TrimSpace(r.DecoyUpstream)
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return "bad_request", "reality.decoy_upstream must be a valid http:// or https:// URL"
		}
		r.DecoyUpstream = raw
		return "", ""
	default:
		return "bad_request", "reality.decoy_mode must be default, static, or proxy"
	}
}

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
