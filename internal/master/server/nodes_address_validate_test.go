package server

import (
	"strings"
	"testing"
)

func TestIsValidNodeAddress(t *testing.T) {
	valid := []string{
		"tyo1.example.com",
		"a-1.sub.example.co.jp",
		"123.example.com",
		"localhost",
		"LOCALHOST",
		"zproxy-dev-agent",
		"zproxy-e2-agent2",
		"zproxy-p1-node2",
		"1.2.3.4",
		"10.99.0.1",
		"192.168.1.1",
		"::1",
		"2001:db8::1",
		"2400:cb00:2048:1::c629:d7a2",
	}
	for _, addr := range valid {
		if !isValidNodeAddress(addr) {
			t.Errorf("isValidNodeAddress(%q) = false, want true", addr)
		}
	}

	invalid := []string{
		"",
		"123456", // all-digit single label
		"https://tyo1.example.com",
		"tyo1.example.com:443",
		"tyo1.example.com/path",
		"999.1.2.3",
		"1.2.3.4.5",
		"-a.example.com",
		"a-.example.com",
		"-badhost",
		"badhost-",
		"a..example.com",
		".example.com",
		"example.com.",
		"a_b.example.com",
		"a b.example.com",
		"2001:db8::1%eth0",
		"[2001:db8::1]",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 128) + "com",
	}
	for _, addr := range invalid {
		if isValidNodeAddress(addr) {
			t.Errorf("isValidNodeAddress(%q) = true, want false", addr)
		}
	}
}
