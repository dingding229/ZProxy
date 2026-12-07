//go:build !linux

package snell

func verifyProcess(pid int, expectedBinPath, expectedCfgPath string) bool {
	return pidAlive(pid)
}
