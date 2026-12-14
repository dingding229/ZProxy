//go:build !linux

package snell

import "context"

type auditNFTRule struct {
	UID          uint32
	CTMark       uint32
	DNSIP        string
	FallbackPort int
	BlockCIDRsV4 []string
	BlockCIDRsV6 []string
	BlockPorts   []string
	SniffTCP     bool
	SniffUDP     bool
}

func syncAuditNFT(_ context.Context, _ []auditNFTRule, _ auditNFTSniffConfig) error { return nil }
func cleanupAuditNFT(_ context.Context) error                                      { return nil }
