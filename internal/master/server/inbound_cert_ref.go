package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type certRefDTO struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Domains  []string `json:"domains"`
	NotAfter int64    `json:"not_after"`
}

// stripCertID 从原始入站 settings JSON 中提取并移除 cert_id，便于后续严格反序列化到 wire.*Settings。
func stripCertID(protocol string, raw json.RawMessage) (stripped json.RawMessage, certID int64, hasCertID bool, err error) {
	if len(raw) == 0 {
		return raw, 0, false, nil
	}
	var top map[string]any
	if uerr := json.Unmarshal(raw, &top); uerr != nil {
		return raw, 0, false, nil // 交给下游 strict decoder 报精确 JSON 错误
	}

	extractNum := func(m map[string]any) (int64, bool, error) {
		v, ok := m["cert_id"]
		if !ok || v == nil {
			return 0, false, nil
		}
		f, ok := v.(float64)
		if !ok || f <= 0 || f != float64(int64(f)) {
			return 0, true, errors.New("cert_id must be a positive integer")
		}
		delete(m, "cert_id")
		return int64(f), true, nil
	}

	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		sec, ok := top["security"].(map[string]any)
		if !ok {
			return raw, 0, false, nil
		}
		id, has, e := extractNum(sec)
		if e != nil {
			return nil, 0, true, e
		}
		if !has {
			return raw, 0, false, nil
		}
		top["security"] = sec
		b, _ := json.Marshal(top)
		return b, id, true, nil

	case wire.ProtoAnyTLS, wire.ProtoHysteria2:
		id, has, e := extractNum(top)
		if e != nil {
			return nil, 0, true, e
		}
		if !has {
			return raw, 0, false, nil
		}
		b, _ := json.Marshal(top)
		return b, id, true, nil
	}
	return raw, 0, false, nil
}

// injectCertID 将 cert_id 写回规范化后的 settings_json，并清除内联 cert_pem/key_pem。
func injectCertID(protocol string, normalizedJSON string, certID int64) string {
	if certID <= 0 {
		return normalizedJSON
	}
	var top map[string]any
	if err := json.Unmarshal([]byte(normalizedJSON), &top); err != nil {
		return normalizedJSON
	}
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		sec, _ := top["security"].(map[string]any)
		if sec != nil {
			delete(sec, "cert_pem")
			delete(sec, "key_pem")
			sec["cert_id"] = certID
			top["security"] = sec
		}
	case wire.ProtoAnyTLS, wire.ProtoHysteria2:
		delete(top, "cert_pem")
		delete(top, "key_pem")
		top["cert_id"] = certID
	}
	b, err := json.Marshal(top)
	if err != nil {
		return normalizedJSON
	}
	return string(b)
}

func (s *Server) validateCertRefForInbound(ctx context.Context, protocol, settingsJSON string) (string, string) {
	certID := store.ExtractCertIDFromSettings(protocol, settingsJSON)
	if certID <= 0 {
		return "", ""
	}
	c, err := s.store.GetCertificate(ctx, certID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "bad_request", fmt.Sprintf("certificate %d not found", certID)
		}
		return "internal_error", "failed to load certificate"
	}
	if c.NeedsReentry {
		return "bad_request", fmt.Sprintf("certificate %d private key requires re-entry and cannot be assigned to inbounds", certID)
	}
	return "", ""
}

func (s *Server) enrichInboundCertRef(ctx context.Context, dto *inboundDTO, inb store.Inbound) {
	certID := inb.CertID
	if certID <= 0 {
		certID = store.ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	}
	if certID <= 0 {
		return
	}
	c, err := s.store.GetCertificate(ctx, certID)
	if err != nil {
		return
	}
	dto.CertRef = &certRefDTO{
		ID:       c.ID,
		Name:     c.Name,
		Domains:  c.Domains,
		NotAfter: c.NotAfter,
	}
}
