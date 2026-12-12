package snell

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type pidRecord struct {
	PID        int    `json:"pid"`
	BinPath    string `json:"bin_path"`
	ConfigPath string `json:"config_path"`
	Hash       string `json:"hash"`
	Port       int    `json:"port"`
}

func pidFilePath(cfgPath string) string {
	if strings.HasSuffix(cfgPath, ".conf") {
		return strings.TrimSuffix(cfgPath, ".conf") + ".pid"
	}
	return cfgPath + ".pid"
}

func writePIDRecord(cfgPath string, rec pidRecord) error {
	p := pidFilePath(cfgPath)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// 使用 O_EXCL 临时文件 + rename，避免可预测临时名被符号链接劫持
	tmp, err := os.CreateTemp(dir, ".snell-pid-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func readPIDRecord(cfgPath string) (pidRecord, bool) {
	b, err := os.ReadFile(pidFilePath(cfgPath))
	if err != nil {
		return pidRecord{}, false
	}
	var rec pidRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.PID <= 0 {
		return pidRecord{}, false
	}
	return rec, true
}

func removePIDRecord(cfgPath string) {
	_ = os.Remove(pidFilePath(cfgPath))
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func stopPIDGracefully(pid int) {
	if !pidAlive(pid) {
		return
	}
	_ = signalProcGroup(pid, syscall.SIGTERM)
	deadline := time.Now().Add(stopGraceTime)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = signalProcGroup(pid, syscall.SIGKILL)
}
