//go:build !linux

package diag

import "errors"

func defaultStatFS(_ string) (FSStat, error) {
	return FSStat{}, errors.New("statfs only supported on linux")
}

func defaultReadMem() (MemStat, error) {
	return MemStat{}, errors.New("meminfo only supported on linux")
}

func defaultListListeningPorts() (ListeningPorts, error) {
	return ListeningPorts{
		TCP: make(map[int]bool),
		UDP: make(map[int]bool),
	}, nil
}
