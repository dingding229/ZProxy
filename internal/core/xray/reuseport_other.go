//go:build !linux

package xray

func drainReusePortBeforeClose(port int) {}
func releaseTrackedListenFDs(port int)   {}
