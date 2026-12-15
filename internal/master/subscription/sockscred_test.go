package subscription

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSocks5SpecialCharsAcrossRenderers(t *testing.T) {
	username := "alice.test_1@org-a"
	password := "P@ss#123:456!%&()*+-./;<=>?[]^_{|}~"

	node := Node{
		Name:       "JP-1 · Socks5",
		ProtoLabel: "Socks5",
		Combo:      ComboSocks5,
		Server:     "jp1.example.com",
		Port:       1080,
		UDP:        true,
		Username:   username,
		Password:   password,
	}

	// 1. URI (socks5://) round-trip via net/url
	uriLine, ok := renderSocks5URI(TargetURI, node)
	if !ok {
		t.Fatalf("renderSocks5URI returned false")
	}
	parsed, err := url.Parse(uriLine)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", uriLine, err)
	}
	if parsed.User == nil {
		t.Fatalf("parsed URI missing userinfo: %s", uriLine)
	}
	gotPass, hasPass := parsed.User.Password()
	if parsed.User.Username() != username || !hasPass || gotPass != password {
		t.Fatalf("URI round-trip mismatch: got (%q, %q), want (%q, %q)", parsed.User.Username(), gotPass, username, password)
	}

	// 2. Shadowrocket URI (socks://base64(user:pass)@host:port)
	srLine, ok := renderSocks5URI(TargetShadowrocket, node)
	if !ok {
		t.Fatalf("renderSocks5URI(shadowrocket) returned false")
	}
	srParsed, err := url.Parse(srLine)
	if err != nil {
		t.Fatalf("url.Parse shadowrocket(%q): %v", srLine, err)
	}
	decodedCred, err := base64.StdEncoding.DecodeString(srParsed.User.Username())
	if err != nil {
		t.Fatalf("base64 decode shadowrocket userinfo: %v", err)
	}
	if string(decodedCred) != username+":"+password {
		t.Fatalf("shadowrocket cred mismatch: got %q, want %q", string(decodedCred), username+":"+password)
	}

	// 3. Clash YAML round-trip
	clashMap, ok := renderSocks5Clash(TargetClash, node)
	if !ok {
		t.Fatalf("renderSocks5Clash returned false")
	}
	clashYAML, err := yaml.Marshal(map[string]any{"proxies": []any{clashMap}})
	if err != nil {
		t.Fatalf("yaml.Marshal clash: %v", err)
	}
	var clashDoc struct {
		Proxies []struct {
			Username string `yaml:"username"`
			Password string `yaml:"password"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(clashYAML, &clashDoc); err != nil {
		t.Fatalf("yaml.Unmarshal clash: %v", err)
	}
	if len(clashDoc.Proxies) != 1 || clashDoc.Proxies[0].Username != username || clashDoc.Proxies[0].Password != password {
		t.Fatalf("Clash YAML round-trip mismatch: %+v", clashDoc.Proxies)
	}

	// 4. sing-box JSON round-trip
	sbMap, ok := renderSocks5SingBox(TargetSingBox, node)
	if !ok {
		t.Fatalf("renderSocks5SingBox returned false")
	}
	sbJSON, err := json.Marshal(sbMap)
	if err != nil {
		t.Fatalf("json.Marshal sing-box: %v", err)
	}
	var sbOut struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(sbJSON, &sbOut); err != nil {
		t.Fatalf("json.Unmarshal sing-box: %v", err)
	}
	if sbOut.Username != username || sbOut.Password != password {
		t.Fatalf("sing-box JSON round-trip mismatch: %+v", sbOut)
	}

	// 5. Surge INI parameter split by ", "
	surgeLine, ok := renderSocks5Surge(node)
	if !ok {
		t.Fatalf("renderSocks5Surge returned false")
	}
	var surgeUser, surgePass string
	for _, part := range strings.Split(surgeLine, ", ") {
		if v, ok := strings.CutPrefix(part, "username="); ok {
			surgeUser = v
		}
		if v, ok := strings.CutPrefix(part, "password="); ok {
			surgePass = v
		}
	}
	if surgeUser != username || surgePass != password {
		t.Fatalf("Surge round-trip mismatch: line=%q got=(%q, %q) want=(%q, %q)", surgeLine, surgeUser, surgePass, username, password)
	}
}
