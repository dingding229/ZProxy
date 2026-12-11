//go:build linux

package snell

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	selfCmdline, _   = os.ReadFile("/proc/self/cmdline")
	resolvedBinCache sync.Map // expectedBinPath -> resolvedBinPath
)

func cachedResolveBin(binPath string) string {
	if v, ok := resolvedBinCache.Load(binPath); ok {
		return v.(string)
	}
	resolved := binPath
	if r, err := filepath.EvalSymlinks(binPath); err == nil {
		resolved = r
	}
	resolvedBinCache.Store(binPath, resolved)
	return resolved
}

// verifyProcess 校验 /proc/<pid>/exe 与 /proc/<pid>/cmdline，防止 PID 被其他进程复用。
func verifyProcess(pid int, expectedBinPath, expectedCfgPath string) bool {
	if !pidAlive(pid) {
		return false
	}
	// Linux 内核在 execve 的 begin_new_exec 阶段即关闭 O_CLOEXEC 管道（导致 Go cmd.Start() 提前返回），
	// 而 mm->arg_start/arg_end 在随后的 load_elf_binary 阶段才更新，因此刚由当前进程 fork 出的子进程
	// 在极短窗口内 /proc/<pid>/cmdline 可能暂时为空或仍残留父进程（selfCmdline）的参数。
	// 仅在存活、非僵尸且 cmdline 处于上述过渡态时短暂重试，对无关进程仍 0ms 返回 false。
	var rawCmd []byte
	var err error
	cmdlinePath := fmt.Sprintf("/proc/%d/cmdline", pid)
	for attempt := 0; attempt < 30; attempt++ {
		rawCmd, err = os.ReadFile(cmdlinePath)
		if err != nil {
			return false
		}
		if len(rawCmd) > 0 && !(len(selfCmdline) > 0 && bytes.Equal(rawCmd, selfCmdline)) {
			break
		}
		if isZombieProc(pid) || !pidAlive(pid) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(rawCmd) == 0 {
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

	resolvedBin := cachedResolveBin(expectedBinPath)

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

func isZombieProc(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// /proc/<pid>/stat 格式：<pid> (<comm>) <state> ...
	idx := bytes.LastIndexByte(b, ')')
	if idx < 0 || idx+2 >= len(b) {
		return false
	}
	return b[idx+2] == 'Z'
}
