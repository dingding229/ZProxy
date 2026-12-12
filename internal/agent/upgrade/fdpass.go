package upgrade

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
)

const (
	EnvInheritedFDs      = "ZPROXY_INHERITED_FDS"
	EnvUpgradePipeFD     = "ZPROXY_UPGRADE_PIPE_FD"
	EnvUpgradeChild      = "ZPROXY_UPGRADE_CHILD"
	EnvUpgradeBinPath    = "ZPROXY_UPGRADE_BIN_PATH"
	EnvUpgradeID           = "ZPROXY_UPGRADE_ID"
	EnvUpgradeGeneration   = "ZPROXY_UPGRADE_GENERATION"
	EnvUpgradeTaskUID      = "ZPROXY_UPGRADE_TASK_UID"
	EnvUpgradeDBInstanceID = "ZPROXY_UPGRADE_DB_INSTANCE_ID"
)

// FDEntry 描述一个通过 ExtraFiles 传递给新进程的监听 socket 文件描述符。
type FDEntry struct {
	Tag     string `json:"tag"`
	Network string `json:"network"` // "tcp" 或 "udp"
	Listen  string `json:"listen"`
	Port    int    `json:"port"`
	FD      int    `json:"fd"`
}

// ExportedFD 是旧进程导出的监听 socket 副本及其元信息。
type ExportedFD struct {
	Entry FDEntry
	File  *os.File
}

// EncodeFDs 将 FD 映射表编码为环境变量字符串。
func EncodeFDs(entries []FDEntry) (string, error) {
	b, err := json.Marshal(entries)
	if err != nil {
		return "", fmt.Errorf("encode inherited fds: %w", err)
	}
	return string(b), nil
}

// DecodeFDs 解析环境变量中的 FD 映射表。
func DecodeFDs(raw string) ([]FDEntry, error) {
	if raw == "" {
		return nil, nil
	}
	var entries []FDEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, fmt.Errorf("decode inherited fds: %w", err)
	}
	for i, e := range entries {
		if e.Tag == "" || (e.Network != "tcp" && e.Network != "udp") || e.Port <= 0 || e.FD < 3 {
			return nil, fmt.Errorf("decode inherited fds: invalid entry[%d]: %+v", i, e)
		}
	}
	return entries, nil
}

type fdKey struct {
	tag     string
	network string
	listen  string
	port    int
}

// FDStore 保存新进程从父进程继承来的监听 socket，按 (tag, network, listen, port) 精确认领。
type FDStore struct {
	mu    sync.Mutex
	files map[fdKey]*os.File
}

// LoadInheritedFDs 从当前进程环境变量加载继承的监听 FD。
// 若未设置环境变量，返回空的 FDStore。
func LoadInheritedFDs() (*FDStore, error) {
	raw := os.Getenv(EnvInheritedFDs)
	if raw == "" {
		return &FDStore{files: make(map[fdKey]*os.File)}, nil
	}
	entries, err := DecodeFDs(raw)
	if err != nil {
		return nil, err
	}
	st := &FDStore{files: make(map[fdKey]*os.File, len(entries))}
	for _, e := range entries {
		f := os.NewFile(uintptr(e.FD), fmt.Sprintf("inherited-%s-%s-%d", e.Tag, e.Network, e.Port))
		if f == nil {
			continue
		}
		k := fdKey{tag: e.Tag, network: e.Network, listen: normalizeListen(e.Listen), port: e.Port}
		st.files[k] = f
	}
	return st, nil
}

func normalizeListen(l string) string {
	if l == "" {
		return "::"
	}
	return l
}

// TakeTCP 认领一个继承的 TCP 监听 socket。成功返回 (*net.TCPListener, true)。
func (s *FDStore) TakeTCP(tag, listen string, port int) (*net.TCPListener, bool) {
	if s == nil {
		return nil, false
	}
	k := fdKey{tag: tag, network: "tcp", listen: normalizeListen(listen), port: port}
	s.mu.Lock()
	f, ok := s.files[k]
	if ok {
		delete(s.files, k)
	}
	s.mu.Unlock()
	if !ok {
		return nil, false
	}
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, false
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil, false
	}
	return tcpLn, true
}

// TakeUDP 认领一个继承的 UDP 监听 socket。成功返回 (*net.UDPConn, true)。
func (s *FDStore) TakeUDP(tag, listen string, port int) (*net.UDPConn, bool) {
	if s == nil {
		return nil, false
	}
	k := fdKey{tag: tag, network: "udp", listen: normalizeListen(listen), port: port}
	s.mu.Lock()
	f, ok := s.files[k]
	if ok {
		delete(s.files, k)
	}
	s.mu.Unlock()
	if !ok {
		return nil, false
	}
	defer f.Close()
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, false
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, false
	}
	return udpConn, true
}

// CloseUnused 关闭所有未被认领的继承 FD，防止文件描述符泄漏。
func (s *FDStore) CloseUnused() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, f := range s.files {
		_ = f.Close()
		delete(s.files, k)
	}
}

// IsUpgradeChild 返回当前进程是否由旧 Agent 在平滑切换时拉起。
func IsUpgradeChild() bool {
	return os.Getenv(EnvUpgradeChild) == "1"
}

// UpgradeChildID 返回平滑切换子进程继承的升级任务 ID（无或非法时返回 0）。
func UpgradeChildID() int64 {
	raw := os.Getenv(EnvUpgradeID)
	if raw == "" {
		return 0
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 0 {
		return 0
	}
	return id
}

// UpgradeChildGeneration 返回平滑切换子进程继承的升级代次标识（R2-08）。
func UpgradeChildGeneration() string {
	return os.Getenv(EnvUpgradeGeneration)
}

// UpgradeChildTaskUID 返回平滑切换子进程继承的不可重用任务标识（H11）。
func UpgradeChildTaskUID() string {
	return os.Getenv(EnvUpgradeTaskUID)
}

// UpgradeChildDBInstanceID 返回平滑切换子进程继承的主控数据库实例标识（H11）。
func UpgradeChildDBInstanceID() string {
	return os.Getenv(EnvUpgradeDBInstanceID)
}

// SignalParentReady 通过 ZPROXY_UPGRADE_PIPE_FD 向旧进程发送就绪信号，并关闭管道写端。
func SignalParentReady() error {
	raw := os.Getenv(EnvUpgradePipeFD)
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return fmt.Errorf("invalid %s=%q", EnvUpgradePipeFD, raw)
	}
	f := os.NewFile(uintptr(fd), "upgrade-ready-pipe")
	if f == nil {
		return fmt.Errorf("invalid pipe fd %d", fd)
	}
	defer f.Close()
	if _, err := f.WriteString("READY\n"); err != nil {
		return fmt.Errorf("write ready pipe: %w", err)
	}
	return nil
}
