package server

import (
	"bytes"
	"context"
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
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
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
	ID        int64           `json:"id"`
	NodeID    int64           `json:"node_id"`
	NodeName  string          `json:"node_name,omitempty"`
	Tag       string          `json:"tag"`
	Name      string          `json:"name"`
	Protocol  string          `json:"protocol"`
	Listen    string          `json:"listen"`
	Port      int             `json:"port"`
	Settings  json.RawMessage `json:"settings"`
	PublicKey       string           `json:"public_key,omitempty"`
	VLESSEncryption string           `json:"vless_encryption,omitempty"`
	CertInfo        *certInfoDTO     `json:"cert_info,omitempty"`
	CertRef         *certRefDTO      `json:"cert_ref,omitempty"`
	XHTTPSplit      *xhttpSplitDTO   `json:"xhttp_split,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
	AccessLog bool             `json:"access_log"`
	AllUsers  bool             `json:"all_users"`
	UserIDs   []int64          `json:"user_ids"`
	UserPorts []store.UserPort `json:"user_ports,omitempty"`
	Enabled   bool             `json:"enabled"`
	Sort       int               `json:"sort"`
	RelayCount int               `json:"relay_count"`
	Relays     []relaySummaryDTO `json:"relays,omitempty"`
	CreatedAt  int64             `json:"created_at"`
	UpdatedAt int64           `json:"updated_at"`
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
		ID:        inb.ID,
		NodeID:    inb.NodeID,
		NodeName:  inb.NodeName,
		Tag:       inb.Tag,
		Name:      inb.Name,
		Protocol:  inb.Protocol,
		Listen:    inb.Listen,
		Port:      inb.Port,
		Settings:  settings,
		PublicKey:       pubKey,
		VLESSEncryption: vlessEnc,
		CertInfo:        certInfo,
		Warnings:        warnings,
		AccessLog: inb.AccessLog,
		AllUsers:  inb.AllUsers,
		UserIDs:   uids,
		UserPorts: userPorts,
		Enabled:   inb.Enabled,
		Sort:      inb.Sort,
		CreatedAt: inb.CreatedAt,
		UpdatedAt: inb.UpdatedAt,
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

func (s *Server) handleGetInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	inb, err := s.store.GetInbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("get inbound failed", "inbound_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	dto := toInboundDTO(inb, true)
	s.enrichInboundCertRef(r.Context(), &dto, inb)
	dtos := []inboundDTO{dto}
	s.attachInboundRelays(r.Context(), dtos)
	s.attachInboundXHTTPSplits(r.Context(), dtos)
	writeJSON(w, http.StatusOK, dtos[0])
}

func (s *Server) handleListAllInbounds(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var nodeID int64
	if raw := q.Get("node_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		nodeID = v
	}
	protocol := strings.TrimSpace(q.Get("protocol"))

	inbounds, err := s.store.ListAllInbounds(r.Context(), nodeID, protocol)
	if err != nil {
		s.log.Error("list all inbounds failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]inboundDTO, 0, len(inbounds))
	for _, inb := range inbounds {
		dto := toInboundDTO(inb, false)
		s.enrichInboundCertRef(r.Context(), &dto, inb)
		out = append(out, dto)
	}
	s.attachInboundRelays(r.Context(), out)
	s.attachInboundXHTTPSplits(r.Context(), out)
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})
}

func (s *Server) handleListNodeInbounds(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), nodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for list inbounds failed", "node_id", nodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	inbounds, err := s.store.ListInboundsByNode(r.Context(), nodeID)
	if err != nil {
		s.log.Error("list inbounds failed", "node_id", nodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]inboundDTO, 0, len(inbounds))
	for _, inb := range inbounds {
		dto := toInboundDTO(inb, false)
		s.enrichInboundCertRef(r.Context(), &dto, inb)
		out = append(out, dto)
	}
	s.attachInboundRelays(r.Context(), out)
	s.attachInboundXHTTPSplits(r.Context(), out)
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for create inbound failed", "node_id", nodeID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Tag        string          `json:"tag"`
		Name       string          `json:"name"`
		Protocol   string          `json:"protocol"`
		Listen     string          `json:"listen"`
		Port       int             `json:"port"`
		Settings   json.RawMessage `json:"settings"`
		XHTTPSplit *xhttpSplitReq  `json:"xhttp_split"`
		AccessLog  bool            `json:"access_log"`
		AllUsers   *bool           `json:"all_users"`
		UserIDs    []int64         `json:"user_ids"`
		Enabled    *bool           `json:"enabled"`
		Sort       int             `json:"sort"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	rawTag := strings.TrimSpace(req.Tag)
	if rawTag == "" {
		rawTag = s.allocateAutoInboundTag(r.Context(), nodeID, node.Name, req.Protocol, req.Port, req.Settings)
	}

	tag, listen, port, errCode, errMsgOrSettings := validateInbound(rawTag, req.Protocol, req.Listen, req.Port, req.Settings, nil)
	if errCode != "" {
		writeError(w, http.StatusBadRequest, errCode, errMsgOrSettings)
		return
	}
	if cCode, cMsg := s.validateCertRefForInbound(r.Context(), req.Protocol, errMsgOrSettings); cCode != "" {
		status := http.StatusBadRequest
		if cCode == "internal_error" {
			status = http.StatusInternalServerError
		}
		writeError(w, status, cCode, cMsg)
		return
	}
	allUsers := true
	if req.AllUsers != nil {
		allUsers = *req.AllUsers
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	splitCfg, spCode, spMsg := validateXHTTPSplitReq(req.XHTTPSplit)
	if spCode != "" {
		writeError(w, http.StatusBadRequest, spCode, spMsg)
		return
	}

	validName, nameErr := validateInboundName(req.Name)
	if nameErr != "" {
		writeError(w, http.StatusBadRequest, "bad_request", nameErr)
		return
	}
	if validName == "" {
		validName = s.allocateAutoInboundName(r.Context(), node, req.Protocol, errMsgOrSettings, 0)
	}

	created, err := s.store.CreateInboundWithSplit(r.Context(), store.Inbound{
		NodeID:       nodeID,
		Tag:          tag,
		Name:         validName,
		Protocol:     req.Protocol,
		Listen:       listen,
		Port:         port,
		SettingsJSON: errMsgOrSettings,
		AccessLog:    req.AccessLog,
		AllUsers:     allUsers,
		Enabled:      enabled,
		Sort:         req.Sort,
	}, req.UserIDs, splitCfg)
	if err != nil {
		if errors.Is(err, store.ErrSplitInvalid) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if errors.Is(err, store.ErrPortRangeExhausted) {
			writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, store.ErrPortConflict) {
			msg := "port is already in use on this node"
			var pce *store.PortConflictError
			if errors.As(err, &pce) {
				msg = pce.Error()
			}
			writeError(w, http.StatusConflict, "port_conflict", msg)
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "inbound tag already exists on this node")
			return
		}
		s.log.Error("create inbound failed", "node_id", nodeID, "tag", tag, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(r.Context(), nodeID)
	auditDetail := map[string]any{
		"node_id":    nodeID,
		"inbound_id": created.ID,
		"protocol":   created.Protocol,
		"port":       created.Port,
	}
	if created.Protocol == wire.ProtoVLESSReality {
		auditDetail["private_key"] = "***"
	} else if created.Protocol == wire.ProtoAnyTLS || created.Protocol == wire.ProtoHysteria2 {
		auditDetail["key_pem"] = "***"
	} else {
		auditRedactXrayInbound(created.Protocol, created.SettingsJSON, auditDetail)
	}
	s.audit(r.Context(), admin.Username, "inbound.create", fmt.Sprintf("%s/%s", node.Name, created.Tag), auditDetail, clientIPString(r))

	dto := toInboundDTO(created, true)
	s.enrichInboundCertRef(r.Context(), &dto, created)
	s.appendSnellCapabilityWarning(r.Context(), &dto, &node)
	s.appendShadowTLSCapabilityWarning(r.Context(), &dto, &node)
	dtos := []inboundDTO{dto}
	s.attachInboundXHTTPSplits(r.Context(), dtos)
	writeJSON(w, http.StatusCreated, dtos[0])
}

func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	existing, err := s.store.GetInbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("get inbound for update failed", "inbound_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Tag        *string          `json:"tag"`
		Name       *string          `json:"name"`
		Protocol   *string          `json:"protocol"`
		Listen     *string          `json:"listen"`
		Port       *int             `json:"port"`
		Settings   *json.RawMessage   `json:"settings"`
		XHTTPSplit optionalRawMessage `json:"xhttp_split"`
		AccessLog  *bool            `json:"access_log"`
		AllUsers   *bool            `json:"all_users"`
		UserIDs    *[]int64         `json:"user_ids"`
		Enabled    *bool            `json:"enabled"`
		Sort       *int             `json:"sort"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	tag := existing.Tag
	if req.Tag != nil {
		tag = *req.Tag
	}
	protocol := existing.Protocol
	if req.Protocol != nil {
		protocol = *req.Protocol
	}
	listen := existing.Listen
	if req.Listen != nil {
		listen = *req.Listen
	}
	port := existing.Port
	if req.Port != nil {
		port = *req.Port
	}
	rawSettings := json.RawMessage(existing.SettingsJSON)
	if req.Settings != nil {
		rawSettings = *req.Settings
	}
	accessLog := existing.AccessLog
	if req.AccessLog != nil {
		accessLog = *req.AccessLog
	}
	allUsers := existing.AllUsers
	if req.AllUsers != nil {
		allUsers = *req.AllUsers
	}
	userIDs := existing.UserIDs
	if req.UserIDs != nil {
		userIDs = *req.UserIDs
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	sort := existing.Sort
	if req.Sort != nil {
		sort = *req.Sort
	}

	validTag, validListen, validPort, errCode, errMsgOrSettings := validateInbound(tag, protocol, listen, port, rawSettings, &existing)
	if errCode != "" {
		writeError(w, http.StatusBadRequest, errCode, errMsgOrSettings)
		return
	}
	if cCode, cMsg := s.validateCertRefForInbound(r.Context(), protocol, errMsgOrSettings); cCode != "" {
		status := http.StatusBadRequest
		if cCode == "internal_error" {
			status = http.StatusInternalServerError
		}
		writeError(w, status, cCode, cMsg)
		return
	}

	splitUpdate, spCode, spMsg := parseXHTTPSplitUpdate(req.XHTTPSplit)
	if spCode != "" {
		writeError(w, http.StatusBadRequest, spCode, spMsg)
		return
	}

	validName := existing.Name
	if req.Name != nil {
		var nameErr string
		validName, nameErr = validateInboundName(*req.Name)
		if nameErr != "" {
			writeError(w, http.StatusBadRequest, "bad_request", nameErr)
			return
		}
	}
	if validName == "" {
		if node, nerr := s.store.GetNode(r.Context(), existing.NodeID); nerr == nil {
			validName = s.allocateAutoInboundName(r.Context(), node, protocol, errMsgOrSettings, existing.ID)
		}
	}

	updated, affectedRelayNodes, err := s.store.UpdateInboundWithRelaysAndSplit(r.Context(), store.Inbound{
		ID:           existing.ID,
		NodeID:       existing.NodeID,
		Tag:          validTag,
		Name:         validName,
		Protocol:     protocol,
		Listen:       validListen,
		Port:         validPort,
		SettingsJSON: errMsgOrSettings,
		AccessLog:    accessLog,
		AllUsers:     allUsers,
		Enabled:      enabled,
		Sort:         sort,
	}, userIDs, splitUpdate)
	if err != nil {
		var inUseErr *store.InboundInUseError
		if errors.As(err, &inUseErr) {
			writeInboundInUseError(w, inUseErr)
			return
		}
		if errors.Is(err, store.ErrSplitInvalid) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if errors.Is(err, store.ErrRelayUnsupported) {
			writeError(w, http.StatusBadRequest, "relay_unsupported", err.Error())
			return
		}
		if errors.Is(err, store.ErrRelayPortConflict) {
			msg := err.Error()
			var rpce *store.RelayPortConflictError
			if errors.As(err, &rpce) {
				msg = rpce.Error()
			}
			writeError(w, http.StatusConflict, "relay_port_conflict", msg)
			return
		}
		if errors.Is(err, store.ErrPortRangeExhausted) {
			writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, store.ErrPortConflict) {
			msg := "port is already in use on this node"
			var pce *store.PortConflictError
			if errors.As(err, &pce) {
				msg = pce.Error()
			}
			writeError(w, http.StatusConflict, "port_conflict", msg)
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "inbound tag already exists on this node")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("update inbound failed", "inbound_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(r.Context(), updated.NodeID)
	for _, relayNodeID := range affectedRelayNodes {
		s.hub.NotifyConfigChanged(relayNodeID)
	}
	if routingNodes, err := s.store.ListNodeIDsAffectedByInbound(r.Context(), updated.ID); err == nil && len(routingNodes) > 0 {
		s.applyChange(r.Context(), routingNodes...)
	}
	auditDetail := map[string]any{
		"node_id":    updated.NodeID,
		"inbound_id": updated.ID,
		"port":       updated.Port,
		"enabled":    updated.Enabled,
	}
	if updated.Protocol == wire.ProtoVLESSReality {
		auditDetail["private_key"] = "***"
	} else if updated.Protocol == wire.ProtoAnyTLS || updated.Protocol == wire.ProtoHysteria2 {
		auditDetail["key_pem"] = "***"
	} else {
		auditRedactXrayInbound(updated.Protocol, updated.SettingsJSON, auditDetail)
	}
	s.audit(r.Context(), admin.Username, "inbound.update", updated.Tag, auditDetail, clientIPString(r))

	dto := toInboundDTO(updated, true)
	s.enrichInboundCertRef(r.Context(), &dto, updated)
	s.appendSnellCapabilityWarning(r.Context(), &dto, nil)
	s.appendShadowTLSCapabilityWarning(r.Context(), &dto, nil)
	dtos := []inboundDTO{dto}
	s.attachInboundXHTTPSplits(r.Context(), dtos)
	writeJSON(w, http.StatusOK, dtos[0])
}

func (s *Server) appendSnellCapabilityWarning(ctx context.Context, dto *inboundDTO, node *store.Node) {
	if dto.Protocol != wire.ProtoSnell {
		return
	}
	if node == nil {
		n, err := s.store.GetNode(ctx, dto.NodeID)
		if err != nil {
			return
		}
		node = &n
	}
	if s.hub != nil && s.hub.Online(node.ID) && !store.NodeHasCapability(node.CapabilitiesJSON, wire.CapSnell) {
		dto.Warnings = append(dto.Warnings, "snell_unavailable_on_node: 该节点当前在线 Agent 不支持 Snell（缺少 snell.v1 能力），请升级 Agent")
	}
}

func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	existing, err := s.store.GetInbound(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("get inbound for delete failed", "inbound_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	deletedRelays, affectedRelayNodes, err := s.store.DeleteInboundWithRelays(r.Context(), id)
	if err != nil {
		var inUseErr *store.InboundInUseError
		if errors.As(err, &inUseErr) {
			writeInboundInUseError(w, inUseErr)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("delete inbound failed", "inbound_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(r.Context(), existing.NodeID)
	for _, relayNodeID := range affectedRelayNodes {
		s.hub.NotifyConfigChanged(relayNodeID)
	}
	if routingNodes, err := s.store.ListNodeIDsAffectedByInbound(r.Context(), id); err == nil && len(routingNodes) > 0 {
		s.applyChange(r.Context(), routingNodes...)
	}

	deletedSummaries := make([]relaySummaryDTO, 0, len(deletedRelays))
	deletedIDs := make([]int64, 0, len(deletedRelays))
	for _, rf := range deletedRelays {
		deletedSummaries = append(deletedSummaries, s.toRelaySummary(rf))
		deletedIDs = append(deletedIDs, rf.ID)
	}
	auditDetail := map[string]any{
		"node_id":    existing.NodeID,
		"inbound_id": id,
	}
	if len(deletedIDs) > 0 {
		auditDetail["deleted_relay_ids"] = deletedIDs
	}
	s.audit(r.Context(), admin.Username, "inbound.delete", existing.Tag, auditDetail, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"deleted_relays": deletedSummaries,
	})
}
