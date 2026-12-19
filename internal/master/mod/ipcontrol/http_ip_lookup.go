package ipcontrol

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/master/ipgeo"
)

func (s *HTTP) resolveKickedIPItems(ctx context.Context) []KickedIPResponse {
	if s.Hub == nil {
		return []KickedIPResponse{}
	}
	raw := s.Kicks(ctx)
	if len(raw) == 0 {
		return []KickedIPResponse{}
	}
	userNames := make(map[int64]string, len(raw))
	if s.Store != nil {
		if users, err := s.Store.Reader.IPUserNames(ctx); err == nil {
			userNames = users
		}
	}
	out := make([]KickedIPResponse, 0, len(raw))
	for _, k := range raw {
		name := userNames[k.UserID]
		if name == "" {
			name = fmt.Sprintf("#%d", k.UserID)
		}
		out = append(out, KickedIPResponse{
			UserID:    k.UserID,
			UserName:  name,
			IP:        k.IP,
			ExpiresAt: k.ExpiresAt,
		})
	}
	return out
}

func (s *HTTP) handleListKickedIPs(w http.ResponseWriter, r *http.Request) {
	items := s.resolveKickedIPItems(r.Context())
	s.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *HTTP) handleDeleteKickedIP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uidStr := strings.TrimSpace(q.Get("user_id"))
	rawIP := strings.TrimSpace(q.Get("ip"))
	uid, err := strconv.ParseInt(uidStr, 10, 64)
	if err != nil || uid <= 0 || rawIP == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "需要有效的 user_id 与 ip 参数")
		return
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "ip 格式无效")
		return
	}
	normIP := addr.Unmap().String()

	if s.Hub != nil {
		s.Hub.DeleteKickedIP(r.Context(), uid, normIP)
	}

	admin, _, _ := s.Session(r.Context())
	s.Audit(r.Context(), admin, "kicked_ip.delete", fmt.Sprintf("user:%d/%s", uid, normIP), map[string]any{
		"user_id": uid,
		"ip":      normIP,
	}, s.ClientIP(r))

	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTP) handleLookupIPBlockStatus(w http.ResponseWriter, r *http.Request) {
	rawIP := strings.TrimSpace(r.URL.Query().Get("ip"))
	if rawIP == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "缺少 ip 参数")
		return
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "请输入有效的单个 IPv4 或 IPv6 地址")
		return
	}
	addr = addr.Unmap()
	ipStr := addr.String()
	ipPrefix := netip.PrefixFrom(addr, addr.BitLen())
	ctx := r.Context()
	now := s.Now()

	// 1. ASN 查询（§8 补充）
	var asnInfo *IPListASN
	if s.IPGeo != nil {
		if resMap, lerr := s.IPGeo.LookupBatch([]string{ipStr}); lerr == nil {
			if res, ok := resMap[ipStr]; ok && res.ASN > 0 {
				asnInfo = &IPListASN{
					ASN:  res.ASN,
					Name: res.ASOrg,
				}
			}
		}
	}

	// 2. 单条节点屏蔽（node_blocks）
	nodeBlocks := make([]IPBlock, 0)
	if blocks, berr := s.Store.ListAllActiveIPBlocks(ctx, now); berr == nil {
		for _, b := range blocks {
			if pfx, _, perr := NormalizeIPBlockPrefix(b.Prefix); perr == nil && pfx.Contains(addr) {
				nodeBlocks = append(nodeBlocks, b)
			}
		}
	}

	// 3. IP 名单命中（lists：含已启用与已停用，便于排查；通过编译区间快照匹配）
	listHits := make([]LookupListHit, 0)
	if s.IPList != nil {
		if lists, lerr := s.Store.ListIPLists(ctx); lerr == nil {
			for _, l := range lists {
				if l.SHA256 == "" {
					continue
				}
				compiled, cerr := s.IPList.files.LoadCompiled(l.SHA256)
				if cerr != nil {
					continue
				}
				if compiled.Contains(addr) {
					listHits = append(listHits, LookupListHit{
						ID:      l.ID,
						Name:    l.Name,
						Action:  l.Action,
						Enabled: l.Enabled,
					})
				}
			}
		}
	}

	// 4. 订阅封禁（sub_bans）
	subBans := make([]SubIPBan, 0)
	if bans, berr := s.Store.Reader.IPSubBans(ctx, now); berr == nil {
		for _, b := range bans {
			if ba, perr := netip.ParseAddr(strings.TrimSpace(b.IP)); perr == nil && ba.Unmap() == addr {
				subBans = append(subBans, b)
			} else if pfx, perr := netip.ParsePrefix(strings.TrimSpace(b.IP)); perr == nil && pfx.Contains(addr) {
				subBans = append(subBans, b)
			}
		}
	}

	// 5. 踢出的 IP（kicks）
	kicks := make([]KickedIPResponse, 0)
	for _, k := range s.resolveKickedIPItems(ctx) {
		if ka, perr := netip.ParseAddr(strings.TrimSpace(k.IP)); perr == nil && ka.Unmap() == addr {
			kicks = append(kicks, k)
		}
	}

	// 6. 待确认候选（candidates：直接按前缀查库，不受分页上限截断）
	candidates, cerr := s.Store.FindIPBlockCandidatesForAddr(ctx, addr)
	if cerr != nil || candidates == nil {
		candidates = make([]IPBlockCandidate, 0)
	}

	// 7. Allow / 保护地址命中说明
	allowMsg := ""
	protectedIP := false
	if s.IPBlock != nil {
		settings := s.Store.LoadIPBlockSettings(ctx)
		allNodes, _ := s.Store.Reader.IPNodes(ctx)
		protected := s.IPBlock.BuildProtectedPrefixes(ctx, settings, allNodes)
		if label, matched := FindProtectedConflict(ipPrefix, protected); matched {
			allowMsg = label
			protectedIP = true
		}
	}
	if allowMsg == "" && ipgeo.IsPrivateIP(addr) {
		allowMsg = "私网/保留地址（默认放行）"
	}

	// 8. 关联已知用户（known_users，近 30 天，直接按 IP 索引查询避免全量加载，L5）
	knownUsers := make([]LookupKnownUser, 0)
	since := now - 30*24*3600
	if rows, kerr := s.Store.ListKnownUsersByIPSince(ctx, ipStr, since); kerr == nil {
		for _, row := range rows {
			name := row.UserName
			if name == "" {
				name = fmt.Sprintf("#%d", row.UserID)
			}
			knownUsers = append(knownUsers, LookupKnownUser{ID: row.UserID, Name: name})
		}
	}

	s.WriteJSON(w, http.StatusOK, map[string]any{
		"ip":          ipStr,
		"asn":         asnInfo,
		"node_blocks": nodeBlocks,
		"lists":       listHits,
		"sub_bans":    subBans,
		"kicks":       kicks,
		"candidates":  candidates,
		"allow":       allowMsg,
		"protected":   protectedIP,
		"known_users": knownUsers,
	})
}
