package users

import (
	"errors"
	"net/http"
	"strings"

	"zproxy/internal/master/mod/auth"
	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

const (
	minSocksUsernameLen = 1
	maxSocksUsernameLen = 64
	minSocksPasswordLen = 8
	maxSocksPasswordLen = 128
)

var commonWeakSocksPasswords = map[string]struct{}{
	"12345678":      {},
	"123456789":     {},
	"1234567890":    {},
	"87654321":      {},
	"987654321":     {},
	"00000000":      {},
	"11111111":      {},
	"12341234":      {},
	"12344321":      {},
	"1q2w3e4r":      {},
	"1qaz2wsx":      {},
	"zaq12wsx":      {},
	"password":      {},
	"password1":     {},
	"password123":   {},
	"passw0rd":      {},
	"p@ssw0rd":      {},
	"p@ssword":      {},
	"qwerty12":      {},
	"qwerty123":     {},
	"qwertyui":      {},
	"qwertyuiop":    {},
	"asdfghjk":      {},
	"asdf1234":      {},
	"admin123":      {},
	"admin1234":     {},
	"admin888":      {},
	"administrator": {},
	"root1234":      {},
	"letmein1":      {},
	"welcome1":      {},
	"iloveyou":      {},
	"abc12345":      {},
	"abcd1234":      {},
	"abcdefgh":      {},
	"changeme":      {},
	"test1234":      {},
	"socks123":      {},
	"socks5123":     {},
	"zproxy123":     {},
	"default1":      {},
}

func validateSocksUsername(u string) error {
	if len(u) < minSocksUsernameLen || len(u) > maxSocksUsernameLen {
		return errors.New("Socks5 用户名长度需为 1–64 位")
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '@' || c == '-' {
			continue
		}
		return errors.New("Socks5 用户名仅支持字母、数字及 . _ @ -")
	}
	return nil
}

func validateSocksPassword(p, username string) error {
	if len(p) < minSocksPasswordLen || len(p) > maxSocksPasswordLen {
		return errors.New("Socks5 密码长度需为 8–128 位")
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x21 || c > 0x7e {
			return errors.New("Socks5 密码仅支持可见 ASCII 字符且不能包含空白")
		}
		if c == ',' || c == '"' || c == '\'' || c == '\\' {
			return errors.New("Socks5 密码不能包含逗号、引号或反斜杠")
		}
	}
	if username != "" && strings.EqualFold(p, username) {
		return errors.New("Socks5 密码不能与用户名相同")
	}
	if isWeakSocksPassword(p) {
		return errors.New("Socks5 密码过于简单，请使用更复杂的密码")
	}
	return nil
}

func isWeakSocksPassword(p string) bool {
	lower := strings.ToLower(p)
	if _, ok := commonWeakSocksPasswords[lower]; ok {
		return true
	}
	allSame := true
	for i := 1; i < len(lower); i++ {
		if lower[i] != lower[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}
	// 连续递增或递减单步字符（如 abcdefgh / 12345678 / 87654321）
	asc, desc := true, true
	for i := 1; i < len(lower); i++ {
		if lower[i] != lower[i-1]+1 {
			asc = false
		}
		if lower[i] != lower[i-1]-1 {
			desc = false
		}
	}
	return asc || desc
}

func (s *HTTP) handleUpdateUserSocksCredentials(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}

	var req struct {
		Username *string `json:"username"`
		Password *string `json:"password"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	// 获取当前用户以便在仅修改一项时校验弱口令（如密码与当前用户名相同）以及确认用户存在。
	existing, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.ServerError(w, r, "handleUpdateUserSocksCredentials", err)
		return
	}

	effUsername := existing.SocksUser
	if req.Username != nil {
		if err := validateSocksUsername(*req.Username); err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		effUsername = *req.Username
	}
	if req.Password != nil {
		if err := validateSocksPassword(*req.Password, effUsername); err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	} else if req.Username != nil && strings.EqualFold(existing.SocksPass, effUsername) {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "Socks5 密码不能与用户名相同")
		return
	}

	updated, changed, bumpedNodes, err := s.Store.UpdateUserSocksCredentials(r.Context(), id, req.Username, req.Password)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		if errors.Is(err, ErrSocksUserConflict) {
			s.WriteError(w, http.StatusConflict, "socks_user_conflict", "Socks5 用户名已被其他用户使用")
			return
		}
		s.ServerError(w, r, "handleUpdateUserSocksCredentials", err)
		return
	}

	if changed {
		for _, nid := range bumpedNodes {
			s.Hub.NotifyConfigChanged(nid)
		}
		s.Audit(r.Context(), admin.Username, "user.update_socks_credentials", updated.Name, map[string]any{
			"user_id":          updated.ID,
			"username_changed": updated.SocksUser != existing.SocksUser,
			"password_changed": updated.SocksPass != existing.SocksPass,
		}, s.ClientIP(r))
	}

	s.WriteJSON(w, http.StatusOK, s.toUserDetailDTO(updated))
}

func (s *HTTP) handleListInboundSocksAccounts(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid inbound id")
		return
	}
	inb, err := s.Reader.InboundProtocol(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "inbound not found")
			return
		}
		s.ServerError(w, r, "handleListInboundSocksAccounts", err)
		return
	}
	if inb != wire.ProtoSocks5 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "inbound is not socks5")
		return
	}
	accounts, err := s.Store.ListInboundSocksAccounts(r.Context(), id)
	if err != nil {
		s.ServerError(w, r, "handleListInboundSocksAccounts", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}
