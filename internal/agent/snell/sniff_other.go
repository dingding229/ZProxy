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

func startSnellSniffer(_ *AuditController, _ bool, _ string, _ *slog.Logger) (*snellSniffer, string, error) {
	return nil, "", nil
}

func (s *snellSniffer) Ports() auditNFTSniffConfig          { return auditNFTSniffConfig{} }
func (s *snellSniffer) Close(_ context.Context, _ bool)     {}
func (s *snellSniffer) CloseUserSessions(_ int64) int       { return 0 }
func (s *snellSniffer) UDPDegradeReason() string            { return "" }
func reconcileOrphanedTProxyRoutes(_ context.Context, _ string, _ *slog.Logger) {}
func CleanupOwnedTProxyRoutesFromMarker(_ context.Context, _ string, _ *slog.Logger) error {
	return nil
}
