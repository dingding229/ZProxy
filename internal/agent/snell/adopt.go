package snell

import (
	"encoding/json"
	"fmt"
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

func logFilePath(cfgPath string) string {
	if strings.HasSuffix(cfgPath, ".conf") {
		return strings.TrimSuffix(cfgPath, ".conf") + ".log"
	}
	return cfgPath + ".log"
}

func writePIDRecord(cfgPath string, rec pidRecord) error {
	p := pidFilePath(cfgPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", p, time.Now().UnixNano())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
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
