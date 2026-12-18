package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

const (
	alnumChars      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlnumChars = "abcdefghijklmnopqrstuvwxyz0123456789"
	maxUserNameLen  = 128
	maxUserNoteLen  = 1024
)

type userListDTO struct {
	ID             int64                   `json:"id"`
	Name           string                  `json:"name"`
	Enabled        bool                    `json:"enabled"`
	Note           string                  `json:"note"`
	MaxOnlineIPs   *int                    `json:"max_online_ips"`
	OnlineIPAction string                  `json:"online_ip_action"`
	CreatedAt      int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
	LastActiveAt   int64                   `json:"last_active_at"`
	Online         bool                    `json:"online"`
	OnlineConns    int                     `json:"online_conns"`
	TodayUp        int64                   `json:"today_up"`
	TodayDown      int64                   `json:"today_down"`
	MonthUp        int64                   `json:"month_up"`
	MonthDown      int64                   `json:"month_down"`
	SubRisk        string                  `json:"sub_risk"`
	Plans          []store.UserPlanSummary `json:"plans"`
}

type userDetailDTO struct {
	ID             int64                   `json:"id"`
	Name           string                  `json:"name"`
	Enabled        bool                    `json:"enabled"`
	SubToken       string                  `json:"sub_token"`
	SubEntries     string                  `json:"sub_entries"`
	UUID           string                  `json:"uuid"`
	SSKey          string                  `json:"ss_key"`
	AnyTLSPass     string                  `json:"anytls_pass"`
	SocksUser      string                  `json:"socks_user"`
	SocksPass      string                  `json:"socks_pass"`
	SnellPSK       string                  `json:"snell_psk"`
	ShadowTLSPass  string                  `json:"shadowtls_pass"`
	Note           string                  `json:"note"`
	MaxOnlineIPs   *int                    `json:"max_online_ips"`
	OnlineIPAction string                  `json:"online_ip_action"`
	LoginEnabled      bool                    `json:"login_enabled"`
	HasPassword       bool                    `json:"has_password"`
	TOTPEnabled       bool                    `json:"totp_enabled"`
	ExtSourcesAllowed  string                  `json:"ext_sources_allowed"`
	ExtMergeEnabled    bool                    `json:"ext_merge_enabled"`
	ExtMergePosition   string                  `json:"ext_merge_position"`
	SubOrderCustomized bool                    `json:"sub_order_customized"`
	CreatedAt          int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
	LastActiveAt   int64                   `json:"last_active_at"`
	Online         bool                    `json:"online"`
	OnlineConns    int                     `json:"online_conns"`
	OnlineNodes    []hub.UserOnlineNode    `json:"online_nodes"`
	TodayUp        int64                   `json:"today_up"`
	TodayDown      int64                   `json:"today_down"`
	MonthUp        int64                   `json:"month_up"`
	MonthDown      int64                   `json:"month_down"`
	SubRisk        string                  `json:"sub_risk"`
	Plans          []store.UserPlanSummary `json:"plans"`
}

func (s *Server) toUserDetailDTO(u store.User) userDetailDTO {
	return s.toUserDetailDTOWithCtx(context.Background(), u)
}

func (s *Server) toUserDetailDTOWithCtx(ctx context.Context, u store.User) userDetailDTO {
	nodes := s.hub.UserOnlineNodes(u.ID)
	if len(nodes) > 0 {
		idx, err := s.sourceIndex(ctx, nil)
		if err != nil {
			s.log.Warn("user source lookup failed", "err", err)
		}
		for i := range nodes {
			if err != nil {
				nodes[i].IPs = []string{}
			} else {
				nodes[i].IPs = idx.visitors(nodes[i].IPs)
			}
		}
	}
	var conns int
	for _, n := range nodes {
		conns += n.Conns
	}
	subRisk := store.SubRiskNone
	subOrderCustomized := false
	var todayUp, todayDown, monthUp, monthDown int64
	if s.store != nil {
		if hasOrder, err := s.store.HasUserSubOrder(ctx, u.ID); err == nil {
			subOrderCustomized = hasOrder
		}
		cfg := s.store.LoadSubLeakConfig(ctx)
		if summary, err := s.store.ComputeUserSubRisk(ctx, u.ID, cfg); err == nil {
			subRisk = summary.Risk
		}
		loc := s.store.LoadTimezone(ctx)
		now := store.Now()
		if todayMap, monthMap, err := s.store.UserTrafficTotals(ctx, store.DayStartUnix(now, loc), store.MonthStartUnix(now, loc)); err == nil {
			t := todayMap[u.ID]
			m := monthMap[u.ID]
			todayUp, todayDown = t.Up, t.Down
			monthUp, monthDown = m.Up, m.Down
		}
	}
	return userDetailDTO{
		ID:             u.ID,
		Name:           u.Name,
		Enabled:        u.Enabled,
		SubToken:       u.SubToken,
		SubEntries:     u.SubEntries,
		UUID:           u.UUID,
		SSKey:          u.SSKey,
		AnyTLSPass:     u.AnyTLSPass,
		SocksUser:      u.SocksUser,
		SocksPass:      u.SocksPass,
		SnellPSK:       u.SnellPSK,
		ShadowTLSPass:  u.ShadowTLSPass,
		Note:           u.Note,
		MaxOnlineIPs:   u.MaxOnlineIPs,
		OnlineIPAction: u.OnlineIPAction,
		LoginEnabled:      u.LoginEnabled,
		HasPassword:       u.PasswordHash != "",
		TOTPEnabled:       u.TOTPEnabled,
		ExtSourcesAllowed:  u.ExtSourcesAllowed,
		ExtMergeEnabled:    u.ExtMergeEnabled,
		ExtMergePosition:   u.ExtMergePosition,
		SubOrderCustomized: subOrderCustomized,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:      u.UpdatedAt,
		LastActiveAt:   u.LastActiveAt,
		Online:         conns > 0,
		OnlineConns:    conns,
		OnlineNodes:    nodes,
		TodayUp:        todayUp,
		TodayDown:      todayDown,
		MonthUp:        monthUp,
		MonthDown:      monthDown,
		SubRisk:        subRisk,
		Plans:          s.loadUserPlanSummariesForDetail(ctx, u.ID),
	}
}

// applyChange 递增受影响节点的 revision 并通知 Hub 下发新配置（自动附带受影响的端口范围中转节点）。
func generateFullUserCreds(name, note string) (store.User, error) {
	u, err := generateProtocolCreds()
	if err != nil {
		return store.User{}, err
	}
	subToken, err := auth.RandomToken()
	if err != nil {
		return store.User{}, err
	}
	u.Name = name
	u.Note = note
	u.Enabled = true
	u.SubToken = subToken
	return u, nil
}

func generateProtocolCreds() (store.User, error) {
	uuidStr, err := randomUUIDv4()
	if err != nil {
		return store.User{}, err
	}
	ssRaw := make([]byte, 32)
	if _, err := rand.Read(ssRaw); err != nil {
		return store.User{}, err
	}
	anytlsPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return store.User{}, err
	}
	socksSuffix, err := randomFromAlphabet(lowerAlnumChars, 8)
	if err != nil {
		return store.User{}, err
	}
	socksPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return store.User{}, err
	}
	snellPSK, err := randomFromAlphabet(alnumChars, 32)
	if err != nil {
		return store.User{}, err
	}
	shadowtlsPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return store.User{}, err
	}
	return store.User{
		UUID:          uuidStr,
		SSKey:         base64.StdEncoding.EncodeToString(ssRaw),
		AnyTLSPass:    anytlsPass,
		SocksUser:     "u" + socksSuffix,
		SocksPass:     socksPass,
		SnellPSK:      snellPSK,
		ShadowTLSPass: shadowtlsPass,
	}, nil
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomFromAlphabet(alphabet string, length int) (string, error) {
	max := big.NewInt(int64(len(alphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
