//go:build !linux

package snell

import (
	"context"
	"log/slog"
)

func ProbeSnellSniffCapabilities(_ *slog.Logger) (tcpOK bool, udpOK bool) {
	return false, false
}

type snellSniffer struct{}

func startSnellSniffer(_ *AuditController, _ bool, _ *slog.Logger) (*snellSniffer, error) {
	return nil, nil
}

func (s *snellSniffer) Ports() auditNFTSniffConfig { return auditNFTSniffConfig{} }
func (s *snellSniffer) Close(_ context.Context)    {}
func cleanupSniffTProxyRoutes(_ context.Context)   {}
