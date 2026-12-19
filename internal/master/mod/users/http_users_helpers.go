package users

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"

	"zproxy/internal/master/mod/auth"
)

const (
	alnumChars      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlnumChars = "abcdefghijklmnopqrstuvwxyz0123456789"
	maxUserNameLen  = 128
	maxUserNoteLen  = 1024
)

type userListDTO struct {
	ID             int64             `json:"id"`
	Name           string            `json:"name"`
	Enabled        bool              `json:"enabled"`
	Note           string            `json:"note"`
	MaxOnlineIPs   *int              `json:"max_online_ips"`
	OnlineIPAction string            `json:"online_ip_action"`
	CreatedAt      int64             `json:"created_at"`
	UpdatedAt      int64             `json:"updated_at"`
	LastActiveAt   int64             `json:"last_active_at"`
	Online         bool              `json:"online"`
	OnlineConns    int               `json:"online_conns"`
	TodayUp        int64             `json:"today_up"`
	TodayDown      int64             `json:"today_down"`
	MonthUp        int64             `json:"month_up"`
	MonthDown      int64             `json:"month_down"`
	SubRisk        string            `json:"sub_risk"`
	Plans          []UserPlanSummary `json:"plans"`
}

func (s *HTTP) toUserDetailDTO(u User) UserDetailDTO {
	return s.toUserDetailDTOWithCtx(context.Background(), u)
}

func (s *HTTP) toUserDetailDTOWithCtx(ctx context.Context, u User) UserDetailDTO {
	nodes := s.Hub.UserOnlineNodes(u.ID)
	if len(nodes) > 0 {
		idx, err := s.Visitors(ctx)
		if err != nil {
			s.Log.Warn("user source lookup failed", "err", err)
		}
		for i := range nodes {
			if err != nil {
				nodes[i].IPs = []string{}
			} else {
				nodes[i].IPs = idx(nodes[i].IPs)
			}
		}
	}
	var conns int
	for _, n := range nodes {
		conns += n.Conns
	}
	subRisk := s.SubRiskNone
	subOrderCustomized := false
	var todayUp, todayDown, monthUp, monthDown int64
	if s.Store != nil {
		if hasOrder, err := s.Reader.HasUserSubOrder(ctx, u.ID); err == nil {
			subOrderCustomized = hasOrder
		}
		if summary, err := s.Reader.ComputeUserSubRisk(ctx, u.ID); err == nil {
			subRisk = summary
		}
		loc := s.Store.LoadTimezone(ctx)
		now := s.Now()
		if todayMap, monthMap, err := s.Reader.UserTrafficTotals(ctx, s.DayStartUnix(now, loc), s.MonthStartUnix(now, loc)); err == nil {
			t := todayMap[u.ID]
			m := monthMap[u.ID]
			todayUp, todayDown = t.Up, t.Down
			monthUp, monthDown = m.Up, m.Down
		}
	}
	return UserDetailDTO{
		ID:                 u.ID,
		Name:               u.Name,
		Enabled:            u.Enabled,
		SubToken:           u.SubToken,
		SubEntries:         u.SubEntries,
		UUID:               u.UUID,
		SSKey:              u.SSKey,
		AnyTLSPass:         u.AnyTLSPass,
		SocksUser:          u.SocksUser,
		SocksPass:          u.SocksPass,
		SnellPSK:           u.SnellPSK,
		ShadowTLSPass:      u.ShadowTLSPass,
		Note:               u.Note,
		MaxOnlineIPs:       u.MaxOnlineIPs,
		OnlineIPAction:     u.OnlineIPAction,
		LoginEnabled:       u.LoginEnabled,
		HasPassword:        u.PasswordHash != "",
		TOTPEnabled:        u.TOTPEnabled,
		ExtSourcesAllowed:  u.ExtSourcesAllowed,
		ExtMergeEnabled:    u.ExtMergeEnabled,
		ExtMergePosition:   u.ExtMergePosition,
		SubOrderCustomized: subOrderCustomized,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
		LastActiveAt:       u.LastActiveAt,
		Online:             conns > 0,
		OnlineConns:        conns,
		OnlineNodes:        nodes,
		TodayUp:            todayUp,
		TodayDown:          todayDown,
		MonthUp:            monthUp,
		MonthDown:          monthDown,
		SubRisk:            subRisk,
		Plans:              s.LoadUserPlanSummariesForDetail(ctx, u.ID),
	}
}

// applyChange 递增受影响节点的 revision 并通知 Hub 下发新配置（自动附带受影响的端口范围中转节点）。
func generateFullUserCreds(name, note string) (User, error) {
	u, err := generateProtocolCreds()
	if err != nil {
		return User{}, err
	}
	subToken, err := auth.RandomToken()
	if err != nil {
		return User{}, err
	}
	u.Name = name
	u.Note = note
	u.Enabled = true
	u.SubToken = subToken
	return u, nil
}

func generateProtocolCreds() (User, error) {
	uuidStr, err := randomUUIDv4()
	if err != nil {
		return User{}, err
	}
	ssRaw := make([]byte, 32)
	if _, err := rand.Read(ssRaw); err != nil {
		return User{}, err
	}
	anytlsPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return User{}, err
	}
	socksSuffix, err := randomFromAlphabet(lowerAlnumChars, 8)
	if err != nil {
		return User{}, err
	}
	socksPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return User{}, err
	}
	snellPSK, err := randomFromAlphabet(alnumChars, 32)
	if err != nil {
		return User{}, err
	}
	shadowtlsPass, err := randomFromAlphabet(alnumChars, 24)
	if err != nil {
		return User{}, err
	}
	return User{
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
