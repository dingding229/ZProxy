package certs

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"strings"

	"zproxy/internal/wire"
)

func normalizeTLSDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	return s
}

func isValidTLSDomain(raw string) bool {
	s := NormalizeTLSDomain(raw)
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.Contains(s, "*") || net.ParseIP(s) != nil {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeAndValidateTLSDomain(raw string) (string, error) {
	s := NormalizeTLSDomain(raw)
	if s == "" {
		return "", nil
	}
	if !IsValidTLSDomain(s) {
		return "", ErrInvalidTLSDomain
	}
	return s, nil
}

func certCoversDomain(certDomains []string, target string) bool {
	t := NormalizeTLSDomain(target)
	if !IsValidTLSDomain(t) {
		return false
	}
	for _, raw := range certDomains {
		d := NormalizeTLSDomain(raw)
		if d == "" {
			continue
		}
		if d == t {
			return true
		}
		if strings.HasPrefix(d, "*.") {
			base := d[2:]
			// 至少保留两级后缀（如 example.com），拒绝 *.com
			if !strings.Contains(base, ".") || strings.Contains(base, "*") {
				continue
			}
			suffix := "." + base
			if strings.HasSuffix(t, suffix) {
				prefix := strings.TrimSuffix(t, suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

func extractCertDomainsFromPEM(certPEM string) []string {
	rest := []byte(certPEM)
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		if len(c.DNSNames) > 0 {
			out := make([]string, 0, len(c.DNSNames))
			for _, d := range c.DNSNames {
				if s := strings.TrimSpace(d); s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		if cn := strings.TrimSpace(c.Subject.CommonName); cn != "" && net.ParseIP(cn) == nil {
			return []string{cn}
		}
		return nil
	}
	return nil
}

func extractTLSServerNameFromSettings(protocol, settingsJSON string) string {
	if settingsJSON == "" {
		return ""
	}
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		var m struct {
			Security struct {
				Type       string `json:"type"`
				ServerName string `json:"server_name"`
			} `json:"security"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil {
			if m.Security.Type == "tls" || (protocol == wire.ProtoTrojan && m.Security.Type == "") {
				return NormalizeTLSDomain(m.Security.ServerName)
			}
		}
	case wire.ProtoAnyTLS:
		var m struct {
			Security   string `json:"security"`
			ServerName string `json:"server_name"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil {
			if m.Security == "" || m.Security == "tls" {
				return NormalizeTLSDomain(m.ServerName)
			}
		}
	case wire.ProtoHysteria2:
		var m struct {
			ServerName string `json:"server_name"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil {
			return NormalizeTLSDomain(m.ServerName)
		}
	}
	return ""
}
