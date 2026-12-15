// Package portguard 提供节点对外监听端口扫描、SSH 端口多源识别与 nftables/conntrack 可用性探测（PORTGUARD1）。
package portguard

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/wire"
)

// Scanner 封装端口与 SSH 扫描依赖，生产使用系统 /proc 与 /etc/ssh/sshd_config，单测可注入临时目录。
type Scanner struct {
	ProcRoot        string
	SSHDConfigPath  string
	SystemdUnitDirs []string
	SelfPID         int
	ProbeNFT        func(ctx context.Context) (available bool, reason string, errMsg string)
}

// DefaultScanner 返回生产环境默认扫描器。
func DefaultScanner() *Scanner {
	return &Scanner{
		ProcRoot:       "/proc",
		SSHDConfigPath: "/etc/ssh/sshd_config",
		SystemdUnitDirs: []string{
			"/etc/systemd/system",
			"/run/systemd/system",
			"/run/systemd/generator",
			"/lib/systemd/system",
			"/usr/lib/systemd/system",
		},
		SelfPID:  os.Getpid(),
		ProbeNFT: defaultProbeNFT,
	}
}

type procSocket struct {
	proto      string // tcp | udp
	localIP    netip.Addr
	localPort  int
	state      string // "0A"=TCP_LISTEN, "01"=TCP_ESTABLISHED, "07"=UDP_LISTEN
	inode      string
	isLoopback bool
}

type procInfo struct {
	pid     int
	comm    string
	cmdline string
}

// Scan 枚举当前节点所有非回环监听端口、识别 SSH 端口并探测 nftables/conntrack 就绪状态。
func (s *Scanner) Scan(ctx context.Context, zproxyTCP, zproxyUDP map[int]bool) wire.PortGuardScanResp {
	resp := wire.PortGuardScanResp{
		SSHPorts:  []int{},
		Listeners: []wire.PortGuardListener{},
	}

	probe := s.ProbeNFT
	if probe == nil {
		probe = defaultProbeNFT
	}
	avail, reason, errMsg := probe(ctx)
	resp.Available = avail
	resp.Reason = reason
	resp.Error = errMsg

	sockets := s.readAllProcSockets()
	inodeToProc := s.mapInodesToProcs(sockets)
	sshdCfgPorts := parseSSHDConfigPorts(s.SSHDConfigPath, 0)
	systemdSSHPorts := parseSystemdSSHSocketPorts(s.SystemdUnitDirs)

	sshSet := make(map[int]bool)
	listenTCPPorts := make(map[int]bool)
	for _, sk := range sockets {
		if sk.proto == "tcp" && sk.state == "0A" && !sk.isLoopback && sk.localPort > 0 && sk.localPort <= 65535 {
			listenTCPPorts[sk.localPort] = true
		}
	}

	type listenKey struct {
		proto string
		port  int
	}
	listenersByKey := make(map[listenKey]wire.PortGuardListener)

	for _, sk := range sockets {
		if sk.localPort <= 0 || sk.localPort > 65535 {
			continue
		}
		pi := inodeToProc[sk.inode]

		// 来源 C：已建立的 SSH 连接（仅当该本端端口确处于 LISTEN 状态时才计入，避免把 sshd 端口转发的临时端口记进去）
		if sk.proto == "tcp" && sk.state == "01" && !sk.isLoopback {
			if listenTCPPorts[sk.localPort] && (isSSHProc(pi) || sk.localPort == 22) {
				sshSet[sk.localPort] = true
			}
			continue
		}

		// 只关注监听端口（TCP 0A / UDP 07），跳过纯回环监听
		if sk.proto == "tcp" && sk.state != "0A" {
			continue
		}
		if sk.proto == "udp" && sk.state != "07" {
			continue
		}
		if sk.isLoopback {
			continue
		}

		kind, uncontrolled := s.classifyListener(sk.proto, sk.localPort, pi, zproxyTCP, zproxyUDP, sshdCfgPorts, systemdSSHPorts)
		if kind == "ssh" {
			sshSet[sk.localPort] = true
		}

		key := listenKey{proto: sk.proto, port: sk.localPort}
		cur, exists := listenersByKey[key]
		if !exists || listenerPriority(kind) > listenerPriority(cur.Kind) || (cur.Process == "" && pi.comm != "") {
			listenersByKey[key] = wire.PortGuardListener{
				Proto:        sk.proto,
				Port:         sk.localPort,
				Process:      pi.comm,
				Kind:         kind,
				Uncontrolled: uncontrolled,
			}
		}
	}

	// 来源 B：参考 sshd_config（含 Include）中的 Port（若该端口正在监听或已配置）
	for p := range sshdCfgPorts {
		if listenTCPPorts[p] {
			sshSet[p] = true
			key := listenKey{proto: "tcp", port: p}
			if cur, ok := listenersByKey[key]; ok && cur.Kind == "other" {
				cur.Kind = "ssh"
				listenersByKey[key] = cur
			}
		}
	}
	// 来源 B2：systemd ssh*.socket ListenStream 端口
	for p := range systemdSSHPorts {
		if listenTCPPorts[p] {
			sshSet[p] = true
			key := listenKey{proto: "tcp", port: p}
			if cur, ok := listenersByKey[key]; ok && cur.Kind == "other" {
				cur.Kind = "ssh"
				listenersByKey[key] = cur
			}
		}
	}
	// 来源 C2：当前环境 SSH_CONNECTION 中的服务端端口（格式 "<cli_ip> <cli_port> <srv_ip> <srv_port>"）
	if envConn := strings.TrimSpace(os.Getenv("SSH_CONNECTION")); envConn != "" {
		fields := strings.Fields(envConn)
		if len(fields) >= 4 {
			if p, err := strconv.Atoi(fields[3]); err == nil && p > 0 && p <= 65535 {
				sshSet[p] = true
			}
		}
	}

	resp.SSHPorts = sortedIntSet(sshSet)
	resp.Listeners = make([]wire.PortGuardListener, 0, len(listenersByKey))
	for _, l := range listenersByKey {
		resp.Listeners = append(resp.Listeners, l)
	}
	sort.Slice(resp.Listeners, func(i, j int) bool {
		if resp.Listeners[i].Port != resp.Listeners[j].Port {
			return resp.Listeners[i].Port < resp.Listeners[j].Port
		}
		return resp.Listeners[i].Proto < resp.Listeners[j].Proto
	})

	if resp.Available && len(resp.SSHPorts) == 0 && resp.Reason == "" {
		resp.Reason = "ssh_unknown"
	}
	return resp
}

// ListenerKey 唯一标识一个 (协议, 端口) 监听槽位。
type ListenerKey struct {
	Proto string
	Port  int
}

// ListenerOwner 描述 /proc 中某监听端口的进程归因（含仅监听回环的程序）。
type ListenerOwner struct {
	Process string
	Kind    string // zproxy | ssh | master | docker | other
}

// LookupListeners 查询指定端口集合在 /proc 中的监听进程（含 127.0.0.1 / ::1 回环监听）。
// 供 probe.run kind=port_check 在试绑定失败后补充进程名与归类使用，不探测 nft。
func (s *Scanner) LookupListeners(ports map[int]bool, zproxyTCP, zproxyUDP map[int]bool) map[ListenerKey]ListenerOwner {
	out := make(map[ListenerKey]ListenerOwner)
	if len(ports) == 0 {
		return out
	}
	sockets := s.readAllProcSockets()
	var filtered []procSocket
	for _, sk := range sockets {
		if !ports[sk.localPort] {
			continue
		}
		if sk.proto == "tcp" && sk.state != "0A" {
			continue
		}
		if sk.proto == "udp" && sk.state != "07" {
			continue
		}
		filtered = append(filtered, sk)
	}
	if len(filtered) == 0 {
		return out
	}
	inodeToProc := s.mapInodesToProcs(filtered)
	sshdCfgPorts := parseSSHDConfigPorts(s.SSHDConfigPath, 0)
	systemdSSHPorts := parseSystemdSSHSocketPorts(s.SystemdUnitDirs)

	for _, sk := range filtered {
		pi := inodeToProc[sk.inode]
		kind, _ := s.classifyListener(sk.proto, sk.localPort, pi, zproxyTCP, zproxyUDP, sshdCfgPorts, systemdSSHPorts)
		key := ListenerKey{Proto: sk.proto, Port: sk.localPort}
		cur, exists := out[key]
		if !exists || listenerPriority(kind) > listenerPriority(cur.Kind) || (cur.Process == "" && pi.comm != "") {
			out[key] = ListenerOwner{
				Process: pi.comm,
				Kind:    kind,
			}
		}
	}
	return out
}

// DetectSSHPorts 仅执行 SSH 端口多源识别（供运行期每 60 秒重扫与开启前校验使用，无需探测 nft，也不读取 /proc/net/udp*）。
func (s *Scanner) DetectSSHPorts() []int {
	sockets := s.readTCPProcSockets()
	inodeToProc := s.mapInodesToProcs(sockets)
	sshdCfgPorts := parseSSHDConfigPorts(s.SSHDConfigPath, 0)
	systemdSSHPorts := parseSystemdSSHSocketPorts(s.SystemdUnitDirs)

	sshSet := make(map[int]bool)
	listenTCP := make(map[int]bool)
	for _, sk := range sockets {
		if sk.proto == "tcp" && sk.state == "0A" && !sk.isLoopback && sk.localPort > 0 && sk.localPort <= 65535 {
			listenTCP[sk.localPort] = true
		}
	}

	for _, sk := range sockets {
		if sk.proto != "tcp" || sk.localPort <= 0 || sk.localPort > 65535 || sk.isLoopback {
			continue
		}
		pi := inodeToProc[sk.inode]
		if sk.state == "0A" {
			if isSSHProc(pi) || (isSystemdProc(pi) && (sk.localPort == 22 || sshdCfgPorts[sk.localPort] || systemdSSHPorts[sk.localPort])) {
				sshSet[sk.localPort] = true
			}
		} else if sk.state == "01" {
			if listenTCP[sk.localPort] && (isSSHProc(pi) || sk.localPort == 22) {
				sshSet[sk.localPort] = true
			}
		}
	}
	for p := range sshdCfgPorts {
		if listenTCP[p] {
			sshSet[p] = true
		}
	}
	for p := range systemdSSHPorts {
		if listenTCP[p] {
			sshSet[p] = true
		}
	}
	if envConn := strings.TrimSpace(os.Getenv("SSH_CONNECTION")); envConn != "" {
		fields := strings.Fields(envConn)
		if len(fields) >= 4 {
			if p, err := strconv.Atoi(fields[3]); err == nil && p > 0 && p <= 65535 {
				sshSet[p] = true
			}
		}
	}
	return sortedIntSet(sshSet)
}

func (s *Scanner) classifyListener(
	proto string,
	port int,
	pi procInfo,
	zproxyTCP, zproxyUDP map[int]bool,
	sshdCfgPorts, systemdSSHPorts map[int]bool,
) (kind string, uncontrolled bool) {
	if (proto == "tcp" && zproxyTCP[port]) || (proto == "udp" && zproxyUDP[port]) {
		return "zproxy", false
	}
	if s.SelfPID > 0 && pi.pid == s.SelfPID {
		return "zproxy", false
	}
	commLow := strings.ToLower(pi.comm)
	if strings.HasPrefix(commLow, "snell-server") || strings.HasPrefix(commLow, "snell-v") || commLow == "zproxy-agent" {
		return "zproxy", false
	}
	if commLow == "zproxy-master" {
		return "master", false
	}
	if commLow == "docker-proxy" {
		return "docker", true
	}
	if proto == "tcp" {
		if isSSHProc(pi) {
			return "ssh", false
		}
		if isSystemdProc(pi) && (port == 22 || sshdCfgPorts[port] || systemdSSHPorts[port]) {
			return "ssh", false
		}
	}
	return "other", false
}

func listenerPriority(kind string) int {
	switch kind {
	case "ssh":
		return 5
	case "zproxy":
		return 4
	case "master":
		return 3
	case "docker":
		return 2
	default:
		return 1
	}
}

func isSSHProc(pi procInfo) bool {
	c := strings.ToLower(pi.comm)
	if c == "sshd" || c == "sshd-session" || c == "dropbear" || strings.HasPrefix(c, "sshd") {
		return true
	}
	cmd := strings.ToLower(pi.cmdline)
	return strings.Contains(cmd, "/sshd") || strings.Contains(cmd, "/dropbear")
}

func isSystemdProc(pi procInfo) bool {
	if pi.pid == 1 {
		return true
	}
	return strings.ToLower(pi.comm) == "systemd"
}

func (s *Scanner) readTCPProcSockets() []procSocket {
	root := s.ProcRoot
	if root == "" {
		root = "/proc"
	}
	var out []procSocket
	out = append(out, parseProcNetFile(filepath.Join(root, "net", "tcp"), "tcp", false)...)
	out = append(out, parseProcNetFile(filepath.Join(root, "net", "tcp6"), "tcp", true)...)
	return out
}

func (s *Scanner) readAllProcSockets() []procSocket {
	root := s.ProcRoot
	if root == "" {
		root = "/proc"
	}
	files := []struct {
		path  string
		proto string
		isV6  bool
	}{
		{filepath.Join(root, "net", "tcp"), "tcp", false},
		{filepath.Join(root, "net", "tcp6"), "tcp", true},
		{filepath.Join(root, "net", "udp"), "udp", false},
		{filepath.Join(root, "net", "udp6"), "udp", true},
	}
	var out []procSocket
	for _, f := range files {
		out = append(out, parseProcNetFile(f.path, f.proto, f.isV6)...)
	}
	return out
}

func parseProcNetFile(path, proto string, isV6 bool) []procSocket {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []procSocket
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		state := strings.ToUpper(fields[3])
		if proto == "tcp" && state != "0A" && state != "01" {
			continue
		}
		if proto == "udp" && state != "07" {
			continue
		}
		ip, port, ok := parseProcHexAddrPort(fields[1], isV6)
		if !ok || port <= 0 {
			continue
		}
		out = append(out, procSocket{
			proto:      proto,
			localIP:    ip,
			localPort:  port,
			state:      state,
			inode:      fields[9],
			isLoopback: ip.IsLoopback(),
		})
	}
	return out
}

func parseProcHexAddrPort(raw string, isV6 bool) (netip.Addr, int, bool) {
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isV6 {
		if len(b) != 4 {
			return netip.Addr{}, 0, false
		}
		// /proc/net/tcp 为小端序 32 位
		addr := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		return addr, int(portVal), true
	}
	if len(b) != 16 {
		return netip.Addr{}, 0, false
	}
	// /proc/net/tcp6 为 4 组小端序 32 位
	var v6 [16]byte
	for i := 0; i < 4; i++ {
		v6[i*4+0] = b[i*4+3]
		v6[i*4+1] = b[i*4+2]
		v6[i*4+2] = b[i*4+1]
		v6[i*4+3] = b[i*4+0]
	}
	addr := netip.AddrFrom16(v6).Unmap()
	return addr, int(portVal), true
}

func (s *Scanner) mapInodesToProcs(sockets []procSocket) map[string]procInfo {
	// 仅收集实际需要解析进程的 socket inode：非回环监听端口（TCP 0A / UDP 07），
	// 以及本端端口处于监听态的非回环 TCP_ESTABLISHED（01）连接，避免把数千条代理转发连接也扫进 /proc。
	listenTCPPorts := make(map[int]bool)
	for _, sk := range sockets {
		if sk.proto == "tcp" && sk.state == "0A" && !sk.isLoopback && sk.localPort > 0 && sk.localPort <= 65535 {
			listenTCPPorts[sk.localPort] = true
		}
	}
	want := make(map[string]struct{}, len(listenTCPPorts)*2+8)
	for _, sk := range sockets {
		if sk.inode == "" || sk.inode == "0" || sk.isLoopback || sk.localPort <= 0 || sk.localPort > 65535 {
			continue
		}
		if sk.proto == "tcp" && sk.state == "01" && !listenTCPPorts[sk.localPort] {
			continue
		}
		want[sk.inode] = struct{}{}
	}
	out := make(map[string]procInfo, len(want))
	if len(want) == 0 {
		return out
	}

	root := s.ProcRoot
	if root == "" {
		root = "/proc"
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if len(out) >= len(want) {
			break
		}
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(root, e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var pi *procInfo
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := target[len("socket:[") : len(target)-1]
			if _, ok := want[inode]; !ok {
				continue
			}
			if pi == nil {
				info := readProcInfo(root, pid)
				pi = &info
			}
			out[inode] = *pi
			if len(out) >= len(want) {
				break
			}
		}
	}
	return out
}

func readProcInfo(procRoot string, pid int) procInfo {
	pidStr := strconv.Itoa(pid)
	commBytes, _ := os.ReadFile(filepath.Join(procRoot, pidStr, "comm"))
	cmdBytes, _ := os.ReadFile(filepath.Join(procRoot, pidStr, "cmdline"))
	cmd := strings.ReplaceAll(string(cmdBytes), "\x00", " ")
	return procInfo{
		pid:     pid,
		comm:    strings.TrimSpace(string(commBytes)),
		cmdline: strings.TrimSpace(cmd),
	}
}

func parseSSHDConfigPorts(path string, depth int) map[int]bool {
	out := make(map[int]bool)
	if path == "" || depth > 5 {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()

	baseDir := filepath.Dir(path)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		switch key {
		case "port":
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				out[p] = true
			}
		case "include":
			for _, pattern := range fields[1:] {
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(baseDir, pattern)
				}
				matches, _ := filepath.Glob(pattern)
				for _, m := range matches {
					for p := range parseSSHDConfigPorts(m, depth+1) {
						out[p] = true
					}
				}
			}
		}
	}
	return out
}

func parseSystemdSSHSocketPorts(dirs []string) map[int]bool {
	out := make(map[int]bool)
	parseFile := func(path string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "ListenStream=") {
				continue
			}
			val := strings.TrimSpace(strings.TrimPrefix(line, "ListenStream="))
			if val == "" {
				continue
			}
			// 格式可能是 "22"、"0.0.0.0:2222"、"[::]:2222"
			if idx := strings.LastIndexByte(val, ':'); idx >= 0 {
				val = val[idx+1:]
			}
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				out[p] = true
			}
		}
	}
	for _, dir := range dirs {
		for _, name := range []string{"ssh.socket", "sshd.socket"} {
			parseFile(filepath.Join(dir, name))
			// 同时读取 systemd drop-in 目录（ssh.socket.d/*.conf、sshd.socket.d/*.conf）
			matches, _ := filepath.Glob(filepath.Join(dir, name+".d", "*.conf"))
			for _, m := range matches {
				parseFile(m)
			}
		}
	}
	return out
}

func sortedIntSet(m map[int]bool) []int {
	if len(m) == 0 {
		return []int{}
	}
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func defaultProbeNFT(ctx context.Context) (available bool, reason string, errMsg string) {
	bin, err := exec.LookPath("nft")
	if err != nil {
		return false, "no_nft", err.Error()
	}
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, bin, "list", "tables").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		low := strings.ToLower(msg)
		if strings.Contains(low, "operation not permitted") || strings.Contains(low, "permission denied") {
			return false, "no_permission", msg
		}
		return false, "nft_error", fmt.Sprintf("%s (%v)", msg, err)
	}
	// 检查 conntrack 是否可用（nf_conntrack proc 文件或模块存在）
	if _, err := os.Stat("/proc/net/nf_conntrack"); err != nil {
		if _, err2 := os.Stat("/proc/sys/net/netfilter/nf_conntrack_max"); err2 != nil {
			if errors.Is(err, os.ErrNotExist) && errors.Is(err2, os.ErrNotExist) {
				return false, "no_conntrack", "nf_conntrack unavailable"
			}
		}
	}
	return true, "", ""
}
