//go:build !linux

package snell

import "zproxy/internal/wire"

type targetCache struct{}

func (*Manager) LiveTargets([]wire.ConnInfo) ([]wire.ConnTarget, bool) { return nil, false }
