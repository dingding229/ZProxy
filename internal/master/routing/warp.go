package routing

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"zproxy/internal/wire"
)

const (
	DefaultWarpAPIBase     = "https://api.cloudflareclient.com"
	DefaultWarpAPIVersion  = "v0a2158"
	SettingWarpAPIVersion  = "warp.api_version"
)

type WarpRegistration struct {
	DeviceID string
	Token    string
	License  string
	Settings wire.WireGuardOutboundSettings
}

type WarpClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

// RegisterWarp 向 Cloudflare 注册一个免费 WARP 账户并生成对应的 WireGuardOutboundSettings。
func (wc *WarpClient) RegisterWarp(ctx context.Context, apiVersion string) (*WarpRegistration, error) {
	baseURL := strings.TrimRight(wc.BaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultWarpAPIBase
	}
	apiVersion = strings.Trim(strings.TrimSpace(apiVersion), "/")
	if apiVersion == "" {
		apiVersion = DefaultWarpAPIVersion
	}
	hc := wc.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}

	// 1. 生成 Curve25519 密钥对
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return nil, fmt.Errorf("warp: rand private key: %w", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("warp: derive public key: %w", err)
	}
	privB64 := base64.StdEncoding.EncodeToString(priv[:])
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	payload := map[string]any{
		"key":           pubB64,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "PC",
		"serial_number": "",
		"locale":        "en_US",
	}
	bodyBytes, _ := json.Marshal(payload)

	regURL := fmt.Sprintf("%s/%s/reg", baseURL, apiVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("warp: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("warp: post %s: %w", regURL, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("warp: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("warp: cloudflare returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed struct {
		ID      string `json:"id"`
		Token   string `json:"token"`
		Account struct {
			License string `json:"license"`
		} `json:"account"`
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
					V4   string `json:"v4"`
					V6   string `json:"v6"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("warp: decode response: %w", err)
	}
	if parsed.ID == "" || len(parsed.Config.Peers) == 0 || parsed.Config.Peers[0].PublicKey == "" {
		return nil, fmt.Errorf("warp: incomplete registration response")
	}

	var reserved []int
	if parsed.Config.ClientID != "" {
		cidBytes, err := base64.StdEncoding.DecodeString(parsed.Config.ClientID)
		if err == nil && len(cidBytes) >= 3 {
			reserved = []int{int(cidBytes[0]), int(cidBytes[1]), int(cidBytes[2])}
		}
	}

	var addrs []string
	if v4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4); v4 != "" {
		if !strings.Contains(v4, "/") {
			v4 += "/32"
		}
		addrs = append(addrs, v4)
	}
	if v6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6); v6 != "" {
		if !strings.Contains(v6, "/") {
			v6 += "/128"
		}
		addrs = append(addrs, v6)
	}
	if len(addrs) == 0 {
		addrs = []string{"172.16.0.2/32"}
	}

	peer := parsed.Config.Peers[0]
	endpoint := strings.TrimSpace(peer.Endpoint.Host)
	if endpoint == "" {
		endpoint = strings.TrimSpace(peer.Endpoint.V4)
	}
	if endpoint == "" {
		endpoint = "engage.cloudflareclient.com:2408"
	}
	if !strings.Contains(endpoint, ":") {
		endpoint += ":2408"
	}

	return &WarpRegistration{
		DeviceID: parsed.ID,
		Token:    parsed.Token,
		License:  parsed.Account.License,
		Settings: wire.WireGuardOutboundSettings{
			SecretKey:      privB64,
			Address:        addrs,
			PeerPublicKey:  peer.PublicKey,
			Endpoint:       endpoint,
			Reserved:       reserved,
			MTU:            1280,
			KeepAliveSec:   25,
			DomainStrategy: wire.DomainStrategyPreferV4,
		},
	}, nil
}

// UnregisterDevice 尝试调用 Cloudflare API 注销已注册的 WARP 设备（尽力而为，失败由调用方忽略）。
func (wc *WarpClient) UnregisterDevice(ctx context.Context, apiVersion, deviceID, token string) error {
	if deviceID == "" || token == "" {
		return nil
	}
	baseURL := strings.TrimRight(wc.BaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultWarpAPIBase
	}
	apiVersion = strings.Trim(strings.TrimSpace(apiVersion), "/")
	if apiVersion == "" {
		apiVersion = DefaultWarpAPIVersion
	}
	hc := wc.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	delURL := fmt.Sprintf("%s/%s/reg/%s", baseURL, apiVersion, deviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("warp: unregister HTTP %d", resp.StatusCode)
	}
	return nil
}
