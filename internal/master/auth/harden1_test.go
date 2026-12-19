package auth

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHarden1UnknownLoginBudget(t *testing.T) {
	s := &Service{
		limiter:         NewRateLimiter(5, time.Minute, time.Now),
		unknownLockouts: make(map[[32]byte]unknownLockoutState),
		inFlight:        make(map[string]int),
	}
	const ip = "192.0.2.11"
	if _, err := s.LoginStep1(t.Context(), strings.Repeat("a", MaxAdminUsernameBytes+1), "", ip, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("oversized login: %v", err)
	}
	if len(s.unknownLockouts)+len(s.inFlight)+len(s.limiter.failures) != 0 {
		t.Fatal("oversized login entered accounting")
	}
	now := time.Now()
	for range maxUserLoginFailures {
		s.recordUnknownUserFailure("Demo", ip, now)
	}
	key := sha256.Sum256([]byte("Demo\x00" + ip))
	if s.unknownLockouts[key].count != maxUserLoginFailures || !s.isUnknownUserLocked("Demo", ip, now) || s.isUnknownUserLocked("Demo", "192.0.2.12", now) {
		t.Fatal("digest key did not preserve per-IP lockout")
	}
}
