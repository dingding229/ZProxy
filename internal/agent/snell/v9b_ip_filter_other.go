//go:build !linux

package snell

import "context"

type snellIPLimitRule struct {
	Port         int
	MaxOnlineIPs int
	Action       string
	AllowedIPs   []string
	BlockedIPs   []string
}

func syncOnlineIPFilterNFT(_ context.Context, _ []snellIPLimitRule) error { return nil }
func cleanupOnlineIPFilterNFT(_ context.Context) error                    { return nil }
