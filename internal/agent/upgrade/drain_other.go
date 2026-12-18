//go:build !linux

package upgrade

import (
	"net"
	"os"
)

func drainPair() (net.Conn, *os.File, error) { return nil, nil, nil }
