package server

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var (
	inboundTagRegex = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	domainRegex     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

type inboundDTO struct {
	ID        int64           `json:"id"`
	NodeID    int64           `json:"node_id"`
	NodeName  string          `json:"node_name,omitempty"`
	Tag       string          `json:"tag"`
	Protocol  string          `json:"protocol"`
	Listen    string          `json:"listen"`
	Port      int             `json:"port"`
	Settings  json.RawMessage `json:"settings"`
	PublicKey string          `json:"public_key,omitempty"`
	AccessLog bool            `json:"access_log"`
	AllUsers  bool            `json:"all_users"`
	UserIDs   []int64         `json:"user_ids"`
	Enabled   bool            `json:"enabled"`
	Sort      int             `json:"sort"`
	CreatedAt int64           `json:"created_at"`
	UpdatedAt int64           `json:"updated_at"`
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
	if inb.Protocol == wire.ProtoVLESSReality {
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
	}

	uids := inb.UserIDs
	if uids == nil {
		uids = []int64{}
	}
	return inboundDTO{
		ID:        inb.ID,
		NodeID:    inb.NodeID,
		NodeName:  inb.NodeName,
		Tag:       inb.Tag,
		Protocol:  inb.Protocol,
		Listen:    inb.Listen,
		Port:      inb.Port,
		Settings:  settings,
		PublicKey: pubKey,
		AccessLog: inb.AccessLog,
		AllUsers:  inb.AllUsers,
		UserIDs:   uids,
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
	if port < 1 || port > 65535 {
		return "", "", 0, "bad_request", "port must be between 1 and 65535"
	}
	listen = strings.TrimSpace(listen)
	if listen == "" {
		listen = "::"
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
		if ssSettings.Method == "2022-blake3-chacha20-poly1305" {
			return "", "", 0, "method_not_supported", "2022-blake3-chacha20-poly1305 does not support EIH multi-user"
		}
		wantLen, err := configbuild.SS2022KeySize(ssSettings.Method)
		if err != nil {
			return "", "", 0, "method_not_supported", "method must be 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm"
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

	case wire.ProtoVLESSReality:
		var rs wire.VLESSRealitySettings
		trimmed := bytes.TrimSpace(rawSettings)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return "", "", 0, "bad_request", "vless_reality settings are required"
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rs); err != nil {
			return "", "", 0, "bad_request", fmt.Sprintf("invalid vless_reality settings: %v", err)
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return "", "", 0, "bad_request", "invalid vless_reality settings: trailing data"
		}

		if rs.Flow != "" {
			return "", "", 0, "flow_not_supported", "Vision 将在后续版本支持"
		}

		rs.Dest = strings.TrimSpace(rs.Dest)
		host, portStr, err := net.SplitHostPort(rs.Dest)
		if err != nil || host == "" {
			return "", "", 0, "bad_request", "dest must be host:port"
		}
		dp, err := strconv.Atoi(portStr)
		if err != nil || dp < 1 || dp > 65535 {
			return "", "", 0, "bad_request", "dest port must be between 1 and 65535"
		}

		if len(rs.ServerNames) == 0 {
			return "", "", 0, "bad_request", "server_names must not be empty"
		}
		cleanNames := make([]string, 0, len(rs.ServerNames))
		for _, sn := range rs.ServerNames {
			sn = strings.TrimSpace(sn)
			if len(sn) == 0 || len(sn) > 253 || !domainRegex.MatchString(sn) {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid server_name %q", sn)
			}
			cleanNames = append(cleanNames, sn)
		}
		rs.ServerNames = cleanNames

		if len(rs.ShortIDs) > 8 {
			return "", "", 0, "bad_request", "short_ids allows at most 8 entries"
		}
		if len(rs.ShortIDs) == 0 {
			rs.ShortIDs = []string{""}
		}
		cleanSIDs := make([]string, 0, len(rs.ShortIDs))
		for _, sid := range rs.ShortIDs {
			sid = strings.TrimSpace(sid)
			if len(sid) > 16 || len(sid)%2 != 0 {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid short_id %q: must be even-length hex up to 16 chars", sid)
			}
			if _, err := hex.DecodeString(sid); err != nil {
				return "", "", 0, "bad_request", fmt.Sprintf("invalid short_id %q: must be valid hex", sid)
			}
			cleanSIDs = append(cleanSIDs, strings.ToLower(sid))
		}
		rs.ShortIDs = cleanSIDs

		if _, err := deriveRealityPublicKey(rs.PrivateKey); err != nil {
			return "", "", 0, "bad_request", err.Error()
		}

		normalized, _ := json.Marshal(rs)
		return tag, listen, port, "", string(normalized)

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
	writeJSON(w, http.StatusOK, toInboundDTO(inb, true))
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
		out = append(out, toInboundDTO(inb, false))
	}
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
		out = append(out, toInboundDTO(inb, false))
	}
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
		Tag       string          `json:"tag"`
		Protocol  string          `json:"protocol"`
		Listen    string          `json:"listen"`
		Port      int             `json:"port"`
		Settings  json.RawMessage `json:"settings"`
		AccessLog bool            `json:"access_log"`
		AllUsers  *bool           `json:"all_users"`
		UserIDs   []int64         `json:"user_ids"`
		Enabled   *bool           `json:"enabled"`
		Sort      int             `json:"sort"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	tag, listen, port, errCode, errMsgOrSettings := validateInbound(req.Tag, req.Protocol, req.Listen, req.Port, req.Settings, nil)
	if errCode != "" {
		writeError(w, http.StatusBadRequest, errCode, errMsgOrSettings)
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

	created, err := s.store.CreateInbound(r.Context(), store.Inbound{
		NodeID:       nodeID,
		Tag:          tag,
		Protocol:     req.Protocol,
		Listen:       listen,
		Port:         port,
		SettingsJSON: errMsgOrSettings,
		AccessLog:    req.AccessLog,
		AllUsers:     allUsers,
		Enabled:      enabled,
		Sort:         req.Sort,
	}, req.UserIDs)
	if err != nil {
		if errors.Is(err, store.ErrPortConflict) {
			writeError(w, http.StatusConflict, "port_conflict", "port is already in use on this node")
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
	}
	s.audit(r.Context(), admin.Username, "inbound.create", fmt.Sprintf("%s/%s", node.Name, created.Tag), auditDetail, clientIPString(r))

	writeJSON(w, http.StatusCreated, toInboundDTO(created, true))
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
		Tag       *string          `json:"tag"`
		Protocol  *string          `json:"protocol"`
		Listen    *string          `json:"listen"`
		Port      *int             `json:"port"`
		Settings  *json.RawMessage `json:"settings"`
		AccessLog *bool            `json:"access_log"`
		AllUsers  *bool            `json:"all_users"`
		UserIDs   *[]int64         `json:"user_ids"`
		Enabled   *bool            `json:"enabled"`
		Sort      *int             `json:"sort"`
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

	updated, err := s.store.UpdateInbound(r.Context(), store.Inbound{
		ID:           existing.ID,
		NodeID:       existing.NodeID,
		Tag:          validTag,
		Protocol:     protocol,
		Listen:       validListen,
		Port:         validPort,
		SettingsJSON: errMsgOrSettings,
		AccessLog:    accessLog,
		AllUsers:     allUsers,
		Enabled:      enabled,
		Sort:         sort,
	}, userIDs)
	if err != nil {
		if errors.Is(err, store.ErrPortConflict) {
			writeError(w, http.StatusConflict, "port_conflict", "port is already in use on this node")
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
	auditDetail := map[string]any{
		"node_id":    updated.NodeID,
		"inbound_id": updated.ID,
		"port":       updated.Port,
		"enabled":    updated.Enabled,
	}
	if updated.Protocol == wire.ProtoVLESSReality {
		auditDetail["private_key"] = "***"
	}
	s.audit(r.Context(), admin.Username, "inbound.update", updated.Tag, auditDetail, clientIPString(r))

	writeJSON(w, http.StatusOK, toInboundDTO(updated, true))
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
	if err := s.store.DeleteInbound(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.log.Error("delete inbound failed", "inbound_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.applyChange(r.Context(), existing.NodeID)
	s.audit(r.Context(), admin.Username, "inbound.delete", existing.Tag, map[string]any{
		"node_id":    existing.NodeID,
		"inbound_id": id,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
