package server

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
)

// KickedIPResponse 对应 GET /api/kicked-ips 与 lookup.kicks 的单条结构。
type KickedIPResponse struct {
	UserID    int64  `json:"user_id"`
	UserName  string `json:"user_name"`
	IP        string `json:"ip"`
	ExpiresAt int64  `json:"expires_at"`
}

type lookupListHit struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	Enabled bool   `json:"enabled"`
}

type lookupKnownUser struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (s *Server) resolveKickedIPItems(ctx context.Context) []KickedIPResponse {
	if s.hub == nil {
		return []KickedIPResponse{}
	}
	raw := s.hub.ListKickedIPs(ctx)
	if len(raw) == 0 {
		return []KickedIPResponse{}
	}
	userNames := make(map[int64]string, len(raw))
	if s.store != nil {
		if users, err := s.store.ListUsers(ctx); err == nil {
			for _, u := range users {
				userNames[u.ID] = u.Name
			}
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

func (s *Server) handleListKickedIPs(w http.ResponseWriter, r *http.Request) {
	items := s.resolveKickedIPItems(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDeleteKickedIP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uidStr := strings.TrimSpace(q.Get("user_id"))
	rawIP := strings.TrimSpace(q.Get("ip"))
	uid, err := strconv.ParseInt(uidStr, 10, 64)
	if err != nil || uid <= 0 || rawIP == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "需要有效的 user_id 与 ip 参数")
		return
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		writeError(w, http.StatusBadRequest, "bad_request", "ip 格式无效")
		return
	}
	normIP := addr.Unmap().String()

	if s.hub != nil {
		s.hub.DeleteKickedIP(r.Context(), uid, normIP)
	}

	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "kicked_ip.delete", fmt.Sprintf("user:%d/%s", uid, normIP), map[string]any{
		"user_id": uid,
		"ip":      normIP,
	}, clientIPString(r))

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLookupIPBlockStatus(w http.ResponseWriter, r *http.Request) {
	rawIP := strings.TrimSpace(r.URL.Query().Get("ip"))
	if rawIP == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "缺少 ip 参数")
		return
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		writeError(w, http.StatusBadRequest, "bad_request", "请输入有效的单个 IPv4 或 IPv6 地址")
		return
	}
	addr = addr.Unmap()
	ipStr := addr.String()
	ipPrefix := netip.PrefixFrom(addr, addr.BitLen())
	ctx := r.Context()
	now := store.Now()

	// 1. ASN 查询（§8 补充）
	var asnInfo *store.IPListASN
	if s.ipgeo != nil {
		if resMap, lerr := s.ipgeo.LookupBatch([]string{ipStr}); lerr == nil {
			if res, ok := resMap[ipStr]; ok && res.ASN > 0 {
				asnInfo = &store.IPListASN{
					ASN:  res.ASN,
					Name: res.ASOrg,
				}
			}
		}
	}

	// 2. 单条节点屏蔽（node_blocks）
	nodeBlocks := make([]store.IPBlock, 0)
	if blocks, berr := s.store.ListAllActiveIPBlocks(ctx, now); berr == nil {
		for _, b := range blocks {
			if pfx, _, perr := store.NormalizeIPBlockPrefix(b.Prefix); perr == nil && pfx.Contains(addr) {
				nodeBlocks = append(nodeBlocks, b)
			}
		}
	}

	// 3. IP 名单命中（lists：含已启用与已停用，便于排查；通过编译区间快照匹配）
	listHits := make([]lookupListHit, 0)
	if s.ipList != nil {
		if lists, lerr := s.store.ListIPLists(ctx); lerr == nil {
			for _, l := range lists {
				if l.SHA256 == "" {
					continue
				}
				compiled, cerr := s.ipList.files.LoadCompiled(l.SHA256)
				if cerr != nil {
					continue
				}
				if compiled.Contains(addr) {
					listHits = append(listHits, lookupListHit{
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
	subBans := make([]store.SubIPBan, 0)
	if bans, berr := s.store.ListActiveSubIPBans(ctx, now); berr == nil {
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
	candidates, cerr := s.store.FindIPBlockCandidatesForAddr(ctx, addr)
	if cerr != nil || candidates == nil {
		candidates = make([]store.IPBlockCandidate, 0)
	}

	// 7. Allow / 保护地址命中说明
	allowMsg := ""
	if s.ipBlock != nil {
		settings := s.store.LoadIPBlockSettings(ctx)
		allNodes, _ := s.store.ListNodes(ctx)
		protected := s.ipBlock.buildProtectedPrefixes(ctx, settings, allNodes)
		if label, matched := findProtectedConflict(ipPrefix, protected); matched {
			allowMsg = label
		}
	}
	if allowMsg == "" && ipgeo.IsPrivateIP(addr) {
		allowMsg = "私网/保留地址（默认放行）"
	}

	// 8. 关联已知用户（known_users，近 30 天）
	knownUsers := make([]lookupKnownUser, 0)
	since := now - 30*24*3600
	if rows, kerr := s.store.ListKnownClientIPsSince(ctx, since); kerr == nil {
		seen := make(map[int64]string)
		for _, row := range rows {
			ra, perr := netip.ParseAddr(strings.TrimSpace(row.IP))
			if perr != nil || ra.Unmap() != addr {
				continue
			}
			if _, ok := seen[row.UserID]; !ok {
				name := row.UserName
				if name == "" {
					name = fmt.Sprintf("#%d", row.UserID)
				}
				seen[row.UserID] = name
			}
		}
		for uid, uname := range seen {
			knownUsers = append(knownUsers, lookupKnownUser{ID: uid, Name: uname})
		}
		sort.Slice(knownUsers, func(i, j int) bool { return knownUsers[i].ID < knownUsers[j].ID })
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ip":          ipStr,
		"asn":         asnInfo,
		"node_blocks": nodeBlocks,
		"lists":       listHits,
		"sub_bans":    subBans,
		"kicks":       kicks,
		"candidates":  candidates,
		"allow":       allowMsg,
		"known_users": knownUsers,
	})
}
