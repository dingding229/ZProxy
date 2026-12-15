//go:build !linux

package snell

import (
	"errors"
	"log/slog"
)

var (
	errSocketNotFound         = errors.New("snell: socket not found")
	errSockDestroyUnsupported = errors.New("snell: SOCK_DESTROY unsupported on non-linux")
)

func enumerateSnellSockets(ports map[int]struct{}, log *slog.Logger) []rawSocket {
	return nil
}

func enumerateSnellSocketsWithErr(ports map[int]struct{}, log *slog.Logger) ([]rawSocket, error) {
	return nil, nil
}

func destroyTCPSocket(key snellConnKey) error {
	return errSockDestroyUnsupported
}
