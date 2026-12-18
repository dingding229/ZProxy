//go:build !linux

package snell

import (
	"fmt"
	"log/slog"
)

type conntrackMonitor struct{}

func startConntrackMonitor(_ func(CompletedFlow), _ *slog.Logger, _ *auditSources) (*conntrackMonitor, error) {
	return nil, fmt.Errorf("snell audit conntrack is only supported on Linux")
}

func (m *conntrackMonitor) Warnings() []string { return nil }
func (m *conntrackMonitor) EnsureSysctls()     {}
func (m *conntrackMonitor) Close()             {}
