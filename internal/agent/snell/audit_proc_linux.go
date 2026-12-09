//go:build linux

package snell

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func configureAuditProcess(cmd *exec.Cmd, spec desiredProc) {
	if !spec.auditEnabled || spec.auditUID == 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid: spec.auditUID,
		Gid: spec.auditGID,
	}
	if spec.port > 0 && spec.port < 1024 {
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_BIND_SERVICE}
	}
}

func chownAuditPath(path string, uid, gid uint32, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return os.Chown(path, int(uid), int(gid))
}
