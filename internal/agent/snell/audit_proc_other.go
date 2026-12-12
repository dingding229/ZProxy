//go:build !linux

package snell

import (
	"os"
	"os/exec"
)

func configureAuditProcess(_ *exec.Cmd, _ desiredProc) {}

func chownAuditPath(path string, _, _ uint32, mode os.FileMode) error {
	return os.Chmod(path, mode)
}

func chownAuditFile(_ *os.File, _, _ uint32) error {
	return nil
}
