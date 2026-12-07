//go:build linux

package snell

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// verifyProcess 校验 /proc/<pid>/exe 与 /proc/<pid>/cmdline，防止 PID 被其他进程复用。
func verifyProcess(pid int, expectedBinPath, expectedCfgPath string) bool {
	if !pidAlive(pid) {
		return false
	}
	rawCmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(rawCmd) == 0 {
		return false
	}
	parts := bytes.Split(bytes.TrimRight(rawCmd, "\x00"), []byte{0})
	args := make([]string, 0, len(parts))
	for _, p := range parts {
		args = append(args, string(p))
	}

	// 必须包含 "-c <expectedCfgPath>"
	hasCfg := false
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-c" && args[i+1] == expectedCfgPath {
			hasCfg = true
			break
		}
	}
	if !hasCfg {
		return false
	}

	resolvedBin := expectedBinPath
	if r, err := filepath.EvalSymlinks(expectedBinPath); err == nil {
		resolvedBin = r
	}

	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err == nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if exe == resolvedBin || exe == expectedBinPath {
			return true
		}
	}

	// 兼容测试环境中的脚本包装器（#!/bin/sh 时 /proc/<pid>/exe 指向解释器，cmdline 含脚本路径）
	for _, a := range args {
		if a == expectedBinPath || a == resolvedBin {
			return true
		}
	}
	return false
}
