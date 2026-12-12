//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// checkDataDirOwner 阻止以 root 身份直接打开归属非 root 用户的 SQLite 数据库，
// 避免新建/重建 WAL/SHM 文件属主变为 root:root 导致运行中的低权限主控进程出现 SQLITE_READONLY。
func checkDataDirOwner(dataDir, dbPath string) error {
	return checkDataDirOwnerForUID(os.Geteuid(), dataDir, dbPath)
}

func checkDataDirOwnerForUID(euid int, dataDir, dbPath string) error {
	if euid != 0 {
		return nil
	}
	target := dbPath
	fi, err := os.Stat(target)
	if err != nil {
		target = dataDir
		fi, err = os.Stat(target)
		if err != nil {
			return nil
		}
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if st.Uid != 0 {
		return fmt.Errorf(
			"refusing to open SQLite as root while %s is owned by uid=%d gid=%d (would make WAL/SHM unwritable for the running service); re-run with: docker exec -u %d:%d <container> zproxy-master ...",
			target, st.Uid, st.Gid, st.Uid, st.Gid,
		)
	}
	return nil
}
