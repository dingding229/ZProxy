package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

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

// stripTLSServerName 从原始入站 settings JSON 中提取并移除 TLS 节点域名 server_name，
// 便于后续严格反序列化到 wire.*Settings，同时校验域名格式。
func stripTLSServerName(protocol string, raw json.RawMessage) (stripped json.RawMessage, serverName string, err error) {
	if len(raw) == 0 {
		return raw, "", nil
	}
	var top map[string]any
	if uerr := json.Unmarshal(raw, &top); uerr != nil {
		return raw, "", nil
	}

	extractStr := func(m map[string]any) (string, bool, error) {
		v, ok := m["server_name"]
		if !ok || v == nil {
			return "", false, nil
		}
		s, ok := v.(string)
		if !ok {
			return "", true, errors.New("服务器域名必须为字符串")
		}
		delete(m, "server_name")
		norm, verr := store.NormalizeAndValidateTLSDomain(s)
		if verr != nil {
			return "", true, verr
		}
		return norm, true, nil
	}

	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		sec, ok := top["security"].(map[string]any)
		if !ok {
			return raw, "", nil
		}
		sn, has, e := extractStr(sec)
		if e != nil {
			return nil, "", e
		}
		if !has {
			return raw, "", nil
		}
		top["security"] = sec
		b, _ := json.Marshal(top)
		return b, sn, nil

	case wire.ProtoAnyTLS, wire.ProtoHysteria2:
		sn, has, e := extractStr(top)
		if e != nil {
			return nil, "", e
		}
		if !has {
			return raw, "", nil
		}
		b, _ := json.Marshal(top)
		return b, sn, nil
	}
	return raw, "", nil
}

// injectTLSServerName 将规范化后的 TLS 节点域名 server_name 写回 settings_json。
func injectTLSServerName(protocol, normalizedJSON, serverName string) string {
	serverName = store.NormalizeTLSDomain(serverName)
	if serverName == "" {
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
			sec["server_name"] = serverName
			top["security"] = sec
		}
	case wire.ProtoAnyTLS, wire.ProtoHysteria2:
		top["server_name"] = serverName
	}
	b, err := json.Marshal(top)
	if err != nil {
		return normalizedJSON
	}
	return string(b)
}

func extractInlineCertPEMForTLS(protocol, settingsJSON string) string {
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		var m struct {
			Security struct {
				Type    string `json:"type"`
				CertPEM string `json:"cert_pem"`
			} `json:"security"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil && (m.Security.Type == "tls" || (protocol == wire.ProtoTrojan && m.Security.Type == "")) {
			return strings.TrimSpace(m.Security.CertPEM)
		}
	case wire.ProtoAnyTLS:
		var m struct {
			Security string `json:"security"`
			CertPEM  string `json:"cert_pem"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil && (m.Security == "" || m.Security == "tls") {
			return strings.TrimSpace(m.CertPEM)
		}
	case wire.ProtoHysteria2:
		var m struct {
			CertPEM string `json:"cert_pem"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil {
			return strings.TrimSpace(m.CertPEM)
		}
	}
	return ""
}

func (s *Server) validateCertRefForInbound(ctx context.Context, protocol, settingsJSON string) (string, string) {
	certID := store.ExtractCertIDFromSettings(protocol, settingsJSON)
	tlsServerName := store.ExtractTLSServerNameFromSettings(protocol, settingsJSON)

	if certID > 0 {
		c, err := s.store.GetCertificate(ctx, certID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "bad_request", fmt.Sprintf("所选证书（ID=%d）不存在", certID)
			}
			return "internal_error", "failed to load certificate"
		}
		if c.NeedsReentry {
			return "bad_request", fmt.Sprintf("所选证书「%s」私钥需要重新录入，暂不可用", c.Name)
		}

		// Reality「偷自己」额外校验：证书不得已过期，且所有 server_names 必须被证书域名覆盖（含通配符）。
		if isReality, serverNames := extractRealityCertCheck(protocol, settingsJSON); isReality {
			if c.NotAfter > 0 && store.Now() > c.NotAfter {
				return "bad_request", fmt.Sprintf("所选证书「%s」已过期，请先续期或更换证书", c.Name)
			}
			for _, sn := range serverNames {
				if !certCoversDomain(c.Domains, sn) {
					return "bad_request", fmt.Sprintf("所选域名 %q 未被证书「%s」覆盖", sn, c.Name)
				}
			}
			return "", ""
		}

		// TLS 节点域名校验：必须被所选证书覆盖（按 RFC 6125 通配符规则）。
		if tlsServerName != "" {
			if !store.CertCoversDomain(c.Domains, tlsServerName) {
				return "bad_request", fmt.Sprintf("服务器域名 %q 未被所选证书「%s」覆盖（证书域名：%s）", tlsServerName, c.Name, strings.Join(c.Domains, ", "))
			}
		}
		return "", ""
	}

	// 内联证书（自签或粘贴 PEM）同样校验自定义 TLS 节点域名是否被证书覆盖。
	if tlsServerName != "" {
		if certPEM := extractInlineCertPEMForTLS(protocol, settingsJSON); certPEM != "" {
			domains := store.ExtractCertDomainsFromPEM(certPEM)
			if !store.CertCoversDomain(domains, tlsServerName) {
				if len(domains) == 0 {
					return "bad_request", fmt.Sprintf("服务器域名 %q 未被当前证书覆盖（证书未包含有效域名）", tlsServerName)
				}
				return "bad_request", fmt.Sprintf("服务器域名 %q 未被当前证书覆盖（证书域名：%s）", tlsServerName, strings.Join(domains, ", "))
			}
		}
	}
	return "", ""
}

func extractRealityCertCheck(protocol, settingsJSON string) (bool, []string) {
	switch protocol {
	case wire.ProtoVLESS:
		var s wire.VLESSSettings
		if json.Unmarshal([]byte(settingsJSON), &s) == nil && s.Security.Type == "reality" && s.Security.Reality != nil {
			return true, s.Security.Reality.ServerNames
		}
	case wire.ProtoTrojan:
		var s wire.TrojanSettings
		if json.Unmarshal([]byte(settingsJSON), &s) == nil && s.Security.Type == "reality" && s.Security.Reality != nil {
			return true, s.Security.Reality.ServerNames
		}
	case wire.ProtoVMess:
		var s wire.VMessSettings
		if json.Unmarshal([]byte(settingsJSON), &s) == nil && s.Security.Type == "reality" && s.Security.Reality != nil {
			return true, s.Security.Reality.ServerNames
		}
	case wire.ProtoAnyTLS:
		var s wire.AnyTLSSettings
		if json.Unmarshal([]byte(settingsJSON), &s) == nil && s.Security == "reality" && s.Reality != nil {
			return true, s.Reality.ServerNames
		}
	}
	return false, nil
}

// certCoversDomain 判断证书 SAN 域名列表是否覆盖目标域名（按 RFC 6125 支持精确匹配与单级通配符 *.example.com）。
func certCoversDomain(certDomains []string, target string) bool {
	return store.CertCoversDomain(certDomains, target)
}

func applyInboundCertRef(dto *inboundDTO, c store.Certificate, now int64) {
	dto.CertRef = &certRefDTO{
		ID:       c.ID,
		Name:     c.Name,
		Domains:  c.Domains,
		NotAfter: c.NotAfter,
	}
	if c.NotAfter > 0 && c.NotAfter <= now {
		dto.Warnings = append(dto.Warnings, fmt.Sprintf("关联证书「%s」已过期，请尽快续期或更换证书", c.Name))
	} else if c.NotAfter > 0 && c.NotAfter-now <= 14*86400 {
		days := (c.NotAfter - now + 86399) / 86400
		dto.Warnings = append(dto.Warnings, fmt.Sprintf("关联证书「%s」将在 %d 天内过期，请及时续期", c.Name, days))
	}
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
	applyInboundCertRef(dto, c, store.Now())
}

func (s *Server) enrichInboundCertRefBatch(ctx context.Context, dtos []inboundDTO, inbs []store.Inbound) {
	certIDs := make([]int64, len(inbs))
	uniq := make([]int64, 0)
	seen := make(map[int64]struct{})
	for i, inb := range inbs {
		cid := inb.CertID
		if cid <= 0 {
			cid = store.ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
		}
		certIDs[i] = cid
		if cid > 0 {
			if _, ok := seen[cid]; !ok {
				seen[cid] = struct{}{}
				uniq = append(uniq, cid)
			}
		}
	}
	if len(uniq) == 0 {
		return
	}
	certMap, err := s.store.ListCertificatesByIDs(ctx, uniq)
	if err != nil || len(certMap) == 0 {
		return
	}
	now := store.Now()
	for i, cid := range certIDs {
		if cid <= 0 {
			continue
		}
		if c, ok := certMap[cid]; ok {
			applyInboundCertRef(&dtos[i], c, now)
		}
	}
}
