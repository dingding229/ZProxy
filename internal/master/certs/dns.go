package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DNSProvider 抽象 DNS-01 挑战的 TXT 记录写入与清理。
type DNSProvider interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
}

// CloudflareZone 表示 Cloudflare Token 可访问的一个 DNS Zone。
type CloudflareZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

const defaultCloudflareAPI = "https://api.cloudflare.com/client/v4"

// CloudflareProvider 使用 Cloudflare API Token 操作 DNS TXT 记录。
type CloudflareProvider struct {
	token    string
	zoneHint string
	baseURL  string
	client   *http.Client

	mu      sync.Mutex
	records map[string]cfRecordRef // "fqdn|value" -> {zoneID, recordID}
}

type cfRecordRef struct {
	zoneID   string
	recordID string
}

func NewCloudflareProvider(token, zoneHint, baseURL string, client *http.Client) *CloudflareProvider {
	if baseURL == "" {
		baseURL = defaultCloudflareAPI
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	return &CloudflareProvider{
		token:    strings.TrimSpace(token),
		zoneHint: strings.Trim(strings.TrimSpace(zoneHint), "."),
		baseURL:  strings.TrimRight(baseURL, "/"),
		client:   client,
		records:  make(map[string]cfRecordRef),
	}
}

type cfEnvelope[T any] struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result T `json:"result"`
}

func (p *CloudflareProvider) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("cloudflare read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("cloudflare %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("cloudflare decode response: %w", err)
		}
	}
	return nil
}

// Verify 校验 Cloudflare Token 有效性并列出可访问的 Zone。
func (p *CloudflareProvider) Verify(ctx context.Context) ([]CloudflareZone, error) {
	var vResp cfEnvelope[struct {
		Status string `json:"status"`
	}]
	if err := p.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil, &vResp); err != nil {
		return nil, err
	}
	if !vResp.Success || strings.ToLower(vResp.Result.Status) != "active" {
		return nil, errors.New("cloudflare token is not active")
	}

	var zResp cfEnvelope[[]CloudflareZone]
	if err := p.doJSON(ctx, http.MethodGet, "/zones?per_page=50", nil, &zResp); err != nil {
		return nil, err
	}
	if !zResp.Success {
		return nil, errors.New("cloudflare list zones failed")
	}
	if zResp.Result == nil {
		return []CloudflareZone{}, nil
	}
	return zResp.Result, nil
}

func (p *CloudflareProvider) findZoneID(ctx context.Context, fqdn string) (string, error) {
	name := strings.Trim(strings.ToLower(fqdn), ".")
	candidates := make([]string, 0, 6)
	if p.zoneHint != "" {
		candidates = append(candidates, strings.ToLower(p.zoneHint))
	}
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		candidates = append(candidates, cand)
	}

	seen := make(map[string]bool)
	for _, cand := range candidates {
		if seen[cand] {
			continue
		}
		seen[cand] = true
		var zResp cfEnvelope[[]CloudflareZone]
		q := "/zones?name=" + url.QueryEscape(cand) + "&status=active"
		if err := p.doJSON(ctx, http.MethodGet, q, nil, &zResp); err != nil {
			return "", err
		}
		if zResp.Success && len(zResp.Result) > 0 {
			return zResp.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: no active zone found for %q", fqdn)
}

func (p *CloudflareProvider) Present(ctx context.Context, fqdn, value string) error {
	zoneID, err := p.findZoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	recName := strings.TrimSuffix(fqdn, ".")
	payload := map[string]any{
		"type":    "TXT",
		"name":    recName,
		"content": value,
		"ttl":     60,
	}
	var cResp cfEnvelope[struct {
		ID string `json:"id"`
	}]
	if err := p.doJSON(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, &cResp); err != nil {
		return err
	}
	if !cResp.Success || cResp.Result.ID == "" {
		return fmt.Errorf("cloudflare: create TXT record failed for %q", recName)
	}
	p.mu.Lock()
	p.records[fqdn+"|"+value] = cfRecordRef{zoneID: zoneID, recordID: cResp.Result.ID}
	p.mu.Unlock()
	return nil
}

func (p *CloudflareProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	p.mu.Lock()
	ref, ok := p.records[fqdn+"|"+value]
	delete(p.records, fqdn+"|"+value)
	p.mu.Unlock()
	if !ok || ref.recordID == "" {
		return nil
	}
	var dResp cfEnvelope[any]
	return p.doJSON(ctx, http.MethodDelete, "/zones/"+ref.zoneID+"/dns_records/"+ref.recordID, nil, &dResp)
}

// ---------- pebble-challtestsrv Provider（仅开发/测试显式开启） ----------

type ChallTestSrvProvider struct {
	baseURL string
	client  *http.Client
}

func NewChallTestSrvProvider(baseURL string, client *http.Client) *ChallTestSrvProvider {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &ChallTestSrvProvider{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		client:  client,
	}
}

func (p *ChallTestSrvProvider) Present(ctx context.Context, fqdn, value string) error {
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	body, _ := json.Marshal(map[string]string{"host": fqdn, "value": value})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/set-txt", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("challtestsrv set-txt: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("challtestsrv set-txt returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (p *ChallTestSrvProvider) CleanUp(ctx context.Context, fqdn, _ string) error {
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	body, _ := json.Marshal(map[string]string{"host": fqdn})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/clear-txt", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("challtestsrv clear-txt: %w", err)
	}
	defer resp.Body.Close()
	return nil
}

// waitTXTPropagation 等待 DNS-01 TXT 记录生效（优先向权威 NS 查询，最多等待 maxWait）。
func waitTXTPropagation(ctx context.Context, fqdn, expected string, maxWait time.Duration) error {
	if maxWait <= 0 {
		maxWait = 2 * time.Minute
	}
	deadline := time.Now().Add(maxWait)
	lookupName := strings.TrimSuffix(fqdn, ".")

	resolvers := buildAuthResolvers(ctx, lookupName)
	for {
		for _, r := range resolvers {
			qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			txts, err := r.LookupTXT(qctx, lookupName)
			cancel()
			if err == nil {
				for _, v := range txts {
					if v == expected {
						return nil
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("dns propagation timeout for %s after %s", lookupName, maxWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

func buildAuthResolvers(ctx context.Context, fqdn string) []*net.Resolver {
	labels := strings.Split(strings.Trim(fqdn, "."), ".")
	var resolvers []*net.Resolver
	for i := 1; i < len(labels)-1; i++ {
		zone := strings.Join(labels[i:], ".")
		qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		nss, err := net.DefaultResolver.LookupNS(qctx, zone)
		cancel()
		if err == nil && len(nss) > 0 {
			for _, ns := range nss {
				host := strings.TrimSuffix(ns.Host, ".")
				if host == "" {
					continue
				}
				nsAddr := net.JoinHostPort(host, "53")
				resolvers = append(resolvers, &net.Resolver{
					PreferGo: true,
					Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(dctx, "udp", nsAddr)
					},
				})
				if len(resolvers) >= 2 {
					break
				}
			}
			break
		}
	}
	resolvers = append(resolvers, net.DefaultResolver)
	return resolvers
}
