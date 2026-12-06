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

func NewSampler() *Sampler {
	return NewSamplerWithDeps(time.Now, nil, nil)
}

func (s *Sampler) Sample(revision int64) wire.Heartbeat {
	now := s.now()
	hb := wire.Heartbeat{
		Time:     now.Unix(),
		Revision: revision,
	}
	s.sampleCPUAndNet(now, &hb)
	return hb
}
