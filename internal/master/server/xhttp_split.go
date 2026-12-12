package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type xhttpSplitReq struct {
	DownloadInboundID int64  `json:"download_inbound_id"`
	CDNHost           string `json:"cdn_host"`
	CDNPort           int    `json:"cdn_port"`
	DownloadHost      string `json:"download_host"`
}

type xhttpSplitDTO struct {
	DownloadInboundID  int64  `json:"download_inbound_id"`
	DownloadInboundTag string `json:"download_inbound_tag,omitempty"`
	CDNHost            string `json:"cdn_host"`
	CDNPort            int    `json:"cdn_port"`
	DownloadHost       string `json:"download_host,omitempty"`
}

func validateVLESSFallbacks(vs *wire.VLESSSettings) (string, string) {
	if len(vs.Fallbacks) == 0 {
		vs.Fallbacks = nil
		return "", ""
	}
	if vs.Transport.Type != "tcp" || (vs.Security.Type != "tls" && vs.Security.Type != "reality") || vs.Decryption != "none" {
		return "bad_request", "vless fallbacks are only allowed with tcp + tls/reality and decryption=none"
	}
	if len(vs.Fallbacks) > 16 {
		return "bad_request", "vless fallbacks cannot exceed 16 rules"
	}
	for i := range vs.Fallbacks {
		fb := &vs.Fallbacks[i]
		fb.Name = strings.TrimSpace(fb.Name)
		fb.ALPN = strings.TrimSpace(fb.ALPN)
		fb.Path = strings.TrimSpace(fb.Path)
		fb.Dest = strings.TrimSpace(fb.Dest)

		if len(fb.Name) > 255 || strings.ContainsAny(fb.Name, " \t\r\n") {
			return "bad_request", fmt.Sprintf("fallbacks[%d].name is invalid", i)
		}
		switch fb.ALPN {
		case "", "h2", "http/1.1":
		default:
			return "bad_request", fmt.Sprintf("fallbacks[%d].alpn must be empty, h2, or http/1.1", i)
		}
		if fb.Path != "" {
			if !strings.HasPrefix(fb.Path, "/") || len(fb.Path) > 256 || strings.ContainsAny(fb.Path, " \t\r\n") {
				return "bad_request", fmt.Sprintf("fallbacks[%d].path must start with '/'", i)
			}
		}
		host, portStr, err := net.SplitHostPort(fb.Dest)
		if err != nil {
			return "bad_request", fmt.Sprintf("fallbacks[%d].dest must be loopback host:port", i)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.IsLoopback() {
			return "bad_request", fmt.Sprintf("fallbacks[%d].dest must use a loopback address (127.0.0.1 or ::1)", i)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "bad_request", fmt.Sprintf("fallbacks[%d].dest port must be between 1 and 65535", i)
		}
		if fb.Xver < 0 || fb.Xver > 2 {
			return "bad_request", fmt.Sprintf("fallbacks[%d].xver must be 0, 1, or 2", i)
		}
		fb.Dest = net.JoinHostPort(addr.String(), strconv.Itoa(p))
	}
	return "", ""
}

func validateSplitHost(raw string, allowIP bool) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 255 || strings.ContainsAny(s, " \t\r\n/\\@'\"") {
		return "", false
	}
	// FA-B-M04：先尝试解析 IP（含带方括号的 IPv6），再对域名分支拒绝冒号。
	unbracketed := s
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		unbracketed = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(unbracketed); err == nil {
		if !allowIP || addr.Zone() != "" {
			return "", false
		}
		return addr.Unmap().String(), true
	}
	if strings.ContainsRune(s, ':') || !domainRegex.MatchString(s) {
		return "", false
	}
	return s, true
}

func validateXHTTPSplitReq(req *xhttpSplitReq) (*store.XHTTPSplit, string, string) {
	if req == nil {
		return nil, "", ""
	}
	if req.DownloadInboundID <= 0 {
		return nil, "bad_request", "xhttp_split.download_inbound_id must be a positive integer"
	}
	cdnHost, ok := validateSplitHost(req.CDNHost, true)
	if !ok {
		return nil, "bad_request", "xhttp_split.cdn_host must be a valid domain or IP"
	}
	cdnPort := req.CDNPort
	if cdnPort == 0 {
		cdnPort = 443
	}
	if cdnPort < 1 || cdnPort > 65535 {
		return nil, "bad_request", "xhttp_split.cdn_port must be between 1 and 65535"
	}
	var dlHost string
	if strings.TrimSpace(req.DownloadHost) != "" {
		h, ok := validateSplitHost(req.DownloadHost, true)
		if !ok {
			return nil, "bad_request", "xhttp_split.download_host must be a valid domain or IP"
		}
		dlHost = h
	}
	return &store.XHTTPSplit{
		DownloadInboundID: req.DownloadInboundID,
		CDNHost:           cdnHost,
		CDNPort:           cdnPort,
		DownloadHost:      dlHost,
	}, "", ""
}

// optionalRawMessage 区分 JSON 字段「未出现」与「显式传 null」。
type optionalRawMessage struct {
	Set bool
	Raw json.RawMessage
}

func (o *optionalRawMessage) UnmarshalJSON(b []byte) error {
	o.Set = true
	o.Raw = append(o.Raw[:0], b...)
	return nil
}

func parseXHTTPSplitUpdate(opt optionalRawMessage) (*store.XHTTPSplitUpdate, string, string) {
	if !opt.Set {
		return nil, "", ""
	}
	trimmed := bytes.TrimSpace(opt.Raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return &store.XHTTPSplitUpdate{Set: true, Split: nil}, "", ""
	}
	var req xhttpSplitReq
	if err := decodeStrictJSON(trimmed, &req); err != nil {
		return nil, "bad_request", fmt.Sprintf("invalid xhttp_split: %v", err)
	}
	sp, errCode, errMsg := validateXHTTPSplitReq(&req)
	if errCode != "" {
		return nil, errCode, errMsg
	}
	return &store.XHTTPSplitUpdate{Set: true, Split: sp}, "", ""
}

func (s *Server) attachInboundXHTTPSplits(ctx context.Context, dtos []inboundDTO) {
	if len(dtos) == 0 {
		return
	}
	ids := make([]int64, 0, len(dtos))
	for _, d := range dtos {
		ids = append(ids, d.ID)
	}
	splits, err := s.store.ListXHTTPSplitsByInboundIDs(ctx, ids)
	if err != nil {
		s.log.Warn("list xhttp splits for inbound DTOs failed", "err", err)
		return
	}
	for i := range dtos {
		if sp, ok := splits[dtos[i].ID]; ok {
			dtos[i].XHTTPSplit = &xhttpSplitDTO{
				DownloadInboundID:  sp.DownloadInboundID,
				DownloadInboundTag: sp.DownloadInboundTag,
				CDNHost:            sp.CDNHost,
				CDNPort:            sp.CDNPort,
				DownloadHost:       sp.DownloadHost,
			}
		}
	}
}

func writeInboundInUseError(w http.ResponseWriter, inUseErr *store.InboundInUseError) {
	refs := inUseErr.Refs
	if refs == nil {
		refs = []store.InboundRef{}
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": map[string]any{
			"code":    "inbound_in_use",
			"message": inUseErr.Error(),
			"refs":    refs,
		},
		"referencing_inbounds": refs,
	})
}
