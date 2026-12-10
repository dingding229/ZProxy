package server

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var (
	inboundTagRegex = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	domainRegex     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

type certInfoDTO struct {
	SubjectCN string   `json:"subject_cn"`
	SANs      []string `json:"sans"`
	NotAfter  int64    `json:"not_after"`
}

type inboundDTO struct {
	ID              int64             `json:"id"`
	NodeID          int64             `json:"node_id"`
	NodeName        string            `json:"node_name,omitempty"`
	Tag             string            `json:"tag"`
	Name            string            `json:"name"`
	Protocol        string            `json:"protocol"`
	Listen          string            `json:"listen"`
	Port            int               `json:"port"`
	Settings        json.RawMessage   `json:"settings"`
	PublicKey       string            `json:"public_key,omitempty"`
	VLESSEncryption string            `json:"vless_encryption,omitempty"`
	CertInfo        *certInfoDTO      `json:"cert_info,omitempty"`
	CertRef         *certRefDTO       `json:"cert_ref,omitempty"`
	XHTTPSplit      *xhttpSplitDTO    `json:"xhttp_split,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
	AccessLog       bool              `json:"access_log"`
	AllUsers        bool              `json:"all_users"`
	UserIDs         []int64           `json:"user_ids"`
	UserPorts       []store.UserPort  `json:"user_ports,omitempty"`
	Enabled         bool              `json:"enabled"`
	Sort            int               `json:"sort"`
	RelayCount      int               `json:"relay_count"`
	Relays          []relaySummaryDTO `json:"relays,omitempty"`
	CreatedAt       int64             `json:"created_at"`
	UpdatedAt       int64             `json:"updated_at"`
}

func parseCertInfo(certPEM string) *certInfoDTO {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	return &certInfoDTO{
		SubjectCN: cert.Subject.CommonName,
		SANs:      sans,
		NotAfter:  cert.NotAfter.Unix(),
	}
}

func deriveRealityPublicKey(privateKeyB64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(privateKeyB64)
	if err != nil {
		return "", fmt.Errorf("private_key must be valid raw url base64: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("private_key must be 32 bytes, got %d", len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("invalid x25519 private_key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func toInboundDTO(inb store.Inbound, includePrivateKey bool) inboundDTO {
	settings := json.RawMessage(inb.SettingsJSON)
	if len(settings) == 0 || !json.Valid(settings) {
		settings = json.RawMessage("{}")
	}
	var pubKey string
	var vlessEnc string
	var certInfo *certInfoDTO
	var warnings []string
	if redacted, pk, ve, ci, warns, handled := redactXrayInboundDTO(inb.Protocol, inb.Listen, settings, includePrivateKey); handled {
		settings = redacted
		pubKey = pk
		vlessEnc = ve
		certInfo = ci
		warnings = warns
	} else if inb.Protocol == wire.ProtoVLESSReality {
		var rs wire.VLESSRealitySettings
		if err := json.Unmarshal(settings, &rs); err == nil {
			if pk, err := deriveRealityPublicKey(rs.PrivateKey); err == nil {
				pubKey = pk
			}
			if !includePrivateKey {
				// 列表中不返回私钥
				redacted := map[string]any{
					"flow":         rs.Flow,
					"dest":         rs.Dest,
					"server_names": rs.ServerNames,
					"short_ids":    rs.ShortIDs,
					"udp":          rs.UDP,
				}
				if b, err := json.Marshal(redacted); err == nil {
					settings = b
				}
			}
		}
	} else if inb.Protocol == wire.ProtoHysteria2 {
		settings, certInfo = redactHysteria2InboundDTO(settings)
	} else if inb.Protocol == wire.ProtoAnyTLS {
		settings, pubKey, certInfo = redactAnyTLSInboundDTO(settings, includePrivateKey)
	}

	uids := inb.UserIDs
	if uids == nil {
		uids = []int64{}
	}
	var userPorts []store.UserPort
	if _, _, isRange := store.InboundPortRange(inb.Protocol, inb.SettingsJSON); isRange {
		userPorts = inb.UserPorts
		if userPorts == nil {
			userPorts = []store.UserPort{}
		}
	} else if len(inb.UserPorts) > 0 {
		userPorts = inb.UserPorts
	}
	return inboundDTO{
		ID:              inb.ID,
		NodeID:          inb.NodeID,
		NodeName:        inb.NodeName,
		Tag:             inb.Tag,
		Name:            inb.Name,
		Protocol:        inb.Protocol,
		Listen:          inb.Listen,
		Port:            inb.Port,
		Settings:        settings,
		PublicKey:       pubKey,
		VLESSEncryption: vlessEnc,
		CertInfo:        certInfo,
		Warnings:        warnings,
		AccessLog:       inb.AccessLog,
		AllUsers:        inb.AllUsers,
		UserIDs:         uids,
		UserPorts:       userPorts,
		Enabled:         inb.Enabled,
		Sort:            inb.Sort,
		CreatedAt:       inb.CreatedAt,
		UpdatedAt:       inb.UpdatedAt,
	}
}

func validateInbound(tag, protocol, listen string, port int, rawSettings json.RawMessage, existing *store.Inbound) (string, string, int, string, string) {
	tag = strings.TrimSpace(tag)
	if !inboundTagRegex.MatchString(tag) {
		return "", "", 0, "bad_request", "tag must match [a-z0-9-]{1,32}"
	}
	listen = strings.TrimSpace(listen)
	if listen == "" {
		listen = "::"
	}

	// 端口范围类入站（ss2022 chacha20、snell）允许 port=0，由各协议校验器自行校验端口范围。
	if protocol != wire.ProtoSS2022 && protocol != wire.ProtoSnell {
		if port < 1 || port > 65535 {
			return "", "", 0, "bad_request", "port must be between 1 and 65535"
		}
	}

	switch protocol {
	case wire.ProtoSocks5:
		var socksSettings wire.Socks5Settings
		trimmed := bytes.TrimSpace(rawSettings)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&socksSettings); err != nil {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid socks5 settings: %v", err)
			}
			if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
				return "", "", 0, "bad_request", "invalid socks5 settings: trailing data"
			}
		}
		normalized, _ := json.Marshal(socksSettings)
		return tag, listen, port, "", string(normalized)

	case wire.ProtoSS2022:
		return validateSS2022Inbound(tag, listen, port, rawSettings, existing)

	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess, wire.ProtoShadowsocks:
		return validateXrayInbound(tag, protocol, listen, port, rawSettings, existing)

	case wire.ProtoVLESSReality:
		return "", "", 0, "protocol_deprecated", "vless_reality is deprecated; use vless with transport=tcp and security=reality"

	case wire.ProtoHysteria2:
		return validateHysteria2Inbound(tag, listen, port, rawSettings, existing)

	case wire.ProtoAnyTLS:
		return validateAnyTLSInbound(tag, listen, port, rawSettings, existing)

	case wire.ProtoSnell:
		return validateSnellInbound(tag, listen, port, rawSettings, existing)

	default:
		return "", "", 0, "protocol_not_supported", fmt.Sprintf("protocol %q is not supported yet", protocol)
	}
}

func (s *Server) handleRealityKeypair(w http.ResponseWriter, _ *http.Request) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		s.log.Error("generate reality keypair failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"private_key": base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		"public_key":  base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	})
}

func (s *Server) handleAnyTLSSelfSigned(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerName string `json:"server_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	sn := strings.TrimSpace(req.ServerName)
	if sn == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "server_name is required")
		return
	}
	var dnsNames []string
	var ipAddrs []net.IP
	if addr, err := netip.ParseAddr(sn); err == nil {
		ipAddrs = append(ipAddrs, net.IP(addr.Unmap().AsSlice()))
	} else if len(sn) <= 253 && domainRegex.MatchString(sn) {
		dnsNames = append(dnsNames, sn)
	} else {
		writeError(w, http.StatusBadRequest, "bad_request", "server_name must be a valid domain or IP address")
		return
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		s.log.Error("generate ecdsa key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		s.log.Error("generate cert serial failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := time.Now()
	notAfter := now.AddDate(10, 0, 0)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: sn},
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		s.log.Error("create self-signed cert failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		s.log.Error("marshal ecdsa key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	writeJSON(w, http.StatusOK, map[string]any{
		"cert_pem":  certPEM,
		"key_pem":   keyPEM,
		"cert_info": parseCertInfo(certPEM),
	})
}
