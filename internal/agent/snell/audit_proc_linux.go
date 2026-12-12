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
	listenPort := spec.port
	if spec.shadowTLS != nil && spec.internalPort > 0 {
		listenPort = spec.internalPort
	}
	if listenPort > 0 && listenPort < 1024 {
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_BIND_SERVICE}
	}
}

func chownAuditPath(path string, uid, gid uint32, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return os.Chown(path, int(uid), int(gid))
}

func chownAuditFile(f *os.File, uid, gid uint32) error {
	if f == nil {
		return nil
	}
	return f.Chown(int(uid), int(gid))
}
