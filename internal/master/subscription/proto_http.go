package subscription

import (
	"fmt"
	"net/url"
	"strings"
)

func renderHTTPURI(_ Target, n Node) (string, bool) {
	if n.Server == "" || n.Port <= 0 {
		return "", false
	}
	scheme := "http"
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		scheme = "https"
	}
	hostPort := formatHostPort(n.Server, n.Port)
	var userPart string
	if n.Username != "" || n.Password != "" {
		userPart = url.UserPassword(n.Username, n.Password).String() + "@"
	}
	return fmt.Sprintf("%s://%s%s#%s", scheme, userPart, hostPort, encodeFragment(n.Name)), true
}

func renderHTTPClash(_ Target, n Node) (map[string]any, bool) {
	if n.Server == "" || n.Port <= 0 {
		return nil, false
	}
	m := map[string]any{
		"name":   n.Name,
		"type":   "http",
		"server": n.Server,
		"port":   n.Port,
	}
	if n.Username != "" {
		m["username"] = n.Username
	}
	if n.Password != "" {
		m["password"] = n.Password
	}
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		m["tls"] = true
		if n.SNI != "" {
			m["sni"] = n.SNI
		}
		if n.Insecure {
			m["skip-cert-verify"] = true
		}
	}
	return m, true
}

func renderHTTPSingBox(_ Target, n Node) (map[string]any, bool) {
	if n.Server == "" || n.Port <= 0 {
		return nil, false
	}
	m := map[string]any{
		"type":        "http",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
	}
	if n.Username != "" {
		m["username"] = n.Username
	}
	if n.Password != "" {
		m["password"] = n.Password
	}
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		tlsObj := map[string]any{"enabled": true}
		if n.SNI != "" {
			tlsObj["server_name"] = n.SNI
		}
		if n.Insecure {
			tlsObj["insecure"] = true
		}
		m["tls"] = tlsObj
	}
	return m, true
}

func renderHTTPSurge(n Node) (string, bool) {
	if n.Server == "" || n.Port <= 0 {
		return "", false
	}
	proto := "http"
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		proto = "https"
	}
	parts := []string{proto, n.Server, fmt.Sprintf("%d", n.Port)}
	if n.Username != "" {
		parts = append(parts, n.Username)
		parts = append(parts, n.Password)
	}
	if proto == "https" {
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		if n.Insecure {
			parts = append(parts, "skip-cert-verify=true")
		}
	}
	return strings.Join(parts, ", "), true
}

func renderHTTPQuanX(n Node, tag string) (string, bool) {
	if n.Server == "" || n.Port <= 0 {
		return "", false
	}
	parts := []string{fmt.Sprintf("http=%s:%d", n.Server, n.Port)}
	if n.Username != "" {
		parts = append(parts, "username="+n.Username)
	}
	if n.Password != "" {
		parts = append(parts, "password="+n.Password)
	}
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		parts = append(parts, "over-tls=true")
		if n.SNI != "" {
			parts = append(parts, "tls-host="+n.SNI)
		}
		if n.Insecure {
			parts = append(parts, "tls-verification=false")
		}
	}
	parts = append(parts, "tag="+tag)
	return strings.Join(parts, ", "), true
}

func renderHTTPLoon(n Node) (string, bool) {
	if n.Server == "" || n.Port <= 0 {
		return "", false
	}
	proto := "http"
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		proto = "https"
	}
	parts := []string{proto, n.Server, fmt.Sprintf("%d", n.Port)}
	if n.Username != "" || n.Password != "" {
		parts = append(parts, n.Username, n.Password)
	}
	if proto == "https" {
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		if n.Insecure {
			parts = append(parts, "skip-cert-verify=true")
		}
	}
	return strings.Join(parts, ", "), true
}

func renderHTTPEgern(n Node, name string) (map[string]any, bool) {
	if n.Server == "" || n.Port <= 0 {
		return nil, false
	}
	inner := map[string]any{
		"name":   name,
		"server": n.Server,
		"port":   n.Port,
	}
	if n.Username != "" {
		inner["username"] = n.Username
	}
	if n.Password != "" {
		inner["password"] = n.Password
	}
	if n.Security == "tls" || n.Combo == ComboHTTPS {
		tlsObj := map[string]any{"enabled": true}
		if n.SNI != "" {
			tlsObj["sni"] = n.SNI
		}
		if n.Insecure {
			tlsObj["skip_cert_verify"] = true
		}
		inner["tls"] = tlsObj
	}
	return map[string]any{"http": inner}, true
}
