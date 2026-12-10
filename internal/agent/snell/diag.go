package snell

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// ProcDiagInfo 描述单个受管 Snell 用户进程的只读诊断快照。
type ProcDiagInfo struct {
	Tag             string
	UserID          int64
	Port            int
	InternalPort    int
	PID             int
	Alive           bool
	AuditEnabled    bool
	BinPath         string
	ShadowTLSActive bool
}

// DiagInfo 是 Snell 子系统的只读诊断快照。
type DiagInfo struct {
	HasAuditInbound bool
	AuditWorkDir    string
	AuditBinDir     string
	BinPaths        BinPaths
	ManagedProcs    []ProcDiagInfo
	OrphanPIDs      []int
	AuditWarnings   []string
}

// DiagSnapshot 收集 Snell 托管进程、审计配置与孤儿进程的只读快照（不修改任何状态）。
func (m *Manager) DiagSnapshot() DiagInfo {
	if m == nil {
		return DiagInfo{}
	}
	m.mu.Lock()
	info := DiagInfo{
		AuditWorkDir: m.auditWorkDir,
		AuditBinDir:  m.auditBinDir,
		BinPaths:     m.bins,
	}
	if info.AuditWorkDir == "" {
		info.AuditWorkDir = DeriveAuditWorkDir(m.dataDir)
	}
	managedPIDs := make(map[int]bool, len(m.procs))
	for k, up := range m.procs {
		pid := up.PID()
		alive := pid > 0 && isPIDAlive(pid)
		if pid > 0 {
			managedPIDs[pid] = true
		}
		if up.spec.auditEnabled {
			info.HasAuditInbound = true
		}
		stlsActive := false
		if m.stlsServers != nil && m.stlsServers[k] != nil {
			stlsActive = true
		}
		info.ManagedProcs = append(info.ManagedProcs, ProcDiagInfo{
			Tag:             k.tag,
			UserID:          k.userID,
			Port:            up.spec.port,
			InternalPort:    up.spec.internalPort,
			PID:             pid,
			Alive:           alive,
			AuditEnabled:    up.spec.auditEnabled,
			BinPath:         up.spec.binPath,
			ShadowTLSActive: stlsActive,
		})
	}
	audit := m.audit
	m.mu.Unlock()

	if audit != nil {
		info.AuditWarnings = audit.Warnings()
	}

	sort.Slice(info.ManagedProcs, func(i, j int) bool {
		if info.ManagedProcs[i].Tag != info.ManagedProcs[j].Tag {
			return info.ManagedProcs[i].Tag < info.ManagedProcs[j].Tag
		}
		return info.ManagedProcs[i].UserID < info.ManagedProcs[j].UserID
	})

	info.OrphanPIDs = scanOrphanSnellPIDs(managedPIDs)
	return info
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// scanOrphanSnellPIDs 只读扫描 /proc 下命令行包含 snell 的进程，找出不在 managedPIDs 中的孤儿进程。
func scanOrphanSnellPIDs(managedPIDs map[int]bool) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	selfPID := os.Getpid()
	var orphans []int
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 || pid == selfPID || managedPIDs[pid] {
			continue
		}
		cmdlineBytes, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(cmdlineBytes) == 0 {
			continue
		}
		parts := strings.Split(string(cmdlineBytes), "\x00")
		if len(parts) == 0 {
			continue
		}
		exeBase := filepath.Base(parts[0])
		if strings.HasPrefix(exeBase, "snell-server") || strings.HasPrefix(exeBase, "snell-v") {
			// 仅统计由 ZProxy 配置文件启动的 snell 进程，避免误报节点上其他无关服务
			full := strings.Join(parts, " ")
			if strings.Contains(full, "zproxy-agent") || strings.Contains(full, "/snell/") {
				orphans = append(orphans, pid)
			}
		}
	}
	sort.Ints(orphans)
	return orphans
}
