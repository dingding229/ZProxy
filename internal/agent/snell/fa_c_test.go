package snell

import (
	"testing"
)

// TestFAC15_ServeDNSNilNoPanic 验证 FA-C-15：serveDNS 收到 r == nil 时不会解引用 panic。
func TestFAC15_ServeDNSNilNoPanic(t *testing.T) {
	p := &UserDNSProxy{}
	p.serveDNS(nil, nil)
}
