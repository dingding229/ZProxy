//go:build !linux

package sysinfo

import (
	"os"
	"runtime"
	"time"

	"zproxy/internal/wire"
)

func Collect() wire.SysInfo {
	host, _ := os.Hostname()
	return wire.SysInfo{
		Hostname: host,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCores: runtime.NumCPU(),
	}
}

type Sampler struct{}

func NewSampler() *Sampler { return &Sampler{} }

func (s *Sampler) Sample(revision int64) wire.Heartbeat {
	return wire.Heartbeat{
		Time:     time.Now().Unix(),
		Revision: revision,
	}
}
