package portguard

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestScannerDetectsSSHIncludeSystemdDockerAndZProxy(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	netDir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 端口映射：
	// 0016 = 22 (sshd, inode 1001)
	// 08AE = 2222 (systemd socket-activated sshd_config Include, inode 1002)
	// 01BB = 443 (zproxy, inode 1003)
	// 1F90 = 8080 (docker-proxy, inode 1004)
	// 0050 = 80 (loopback 127.0.0.1:80, 应跳过)
	tcpContent := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0000000000000000 100 0 0 10 0
   2: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1 0000000000000000 100 0 0 10 0
   3: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0000000000000000 100 0 0 10 0
   4: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1005 1 0000000000000000 100 0 0 10 0
`
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0o644); err != nil {
		t.Fatal(err)
	}

	makeProc := func(pid, comm, inode string) {
		pdir := filepath.Join(procRoot, pid)
		fdDir := filepath.Join(pdir, "fd")
		_ = os.MkdirAll(fdDir, 0o755)
		_ = os.WriteFile(filepath.Join(pdir, "comm"), []byte(comm+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(pdir, "cmdline"), []byte("/usr/sbin/"+comm+"\x00"), 0o644)
		_ = os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, "3"))
	}
	makeProc("100", "sshd", "1001")
	makeProc("1", "systemd", "1002")
	makeProc("200", "zproxy-agent", "1003")
	makeProc("300", "docker-proxy", "1004")

	// sshd_config + Include 目录
	sshDir := filepath.Join(root, "etc", "ssh")
	incDir := filepath.Join(sshDir, "sshd_config.d")
	_ = os.MkdirAll(incDir, 0o755)
	_ = os.WriteFile(filepath.Join(sshDir, "sshd_config"), []byte("Include sshd_config.d/*.conf\n"), 0o644)
	_ = os.WriteFile(filepath.Join(incDir, "custom.conf"), []byte("Port 2222 # custom ssh\n"), 0o644)

	sc := &Scanner{
		ProcRoot:       procRoot,
		SSHDConfigPath: filepath.Join(sshDir, "sshd_config"),
		SelfPID:        200,
		ProbeNFT:       func(context.Context) (bool, string, string) { return true, "", "" },
	}
	resp := sc.Scan(context.Background(), map[int]bool{443: true}, nil)
	if !resp.Available || resp.Reason != "" {
		t.Fatalf("expected available=true reason='', got avail=%v reason=%q err=%q", resp.Available, resp.Reason, resp.Error)
	}
	if !slices.Equal(resp.SSHPorts, []int{22, 2222}) {
		t.Fatalf("expected ssh_ports=[22 2222], got %v", resp.SSHPorts)
	}

	byPort := map[int]string{}
	uncontrolled := map[int]bool{}
	for _, l := range resp.Listeners {
		byPort[l.Port] = l.Kind
		uncontrolled[l.Port] = l.Uncontrolled
	}
	if byPort[22] != "ssh" || byPort[2222] != "ssh" || byPort[443] != "zproxy" || byPort[8080] != "docker" || !uncontrolled[8080] {
		t.Fatalf("unexpected listeners classification: %+v", resp.Listeners)
	}
	if _, hasLoopback := byPort[80]; hasLoopback {
		t.Fatalf("loopback port 80 should be excluded from listeners")
	}
}

func TestScannerSSHUnknownWhenNoSSHDetected(t *testing.T) {
	sc := &Scanner{
		ProcRoot:       t.TempDir(),
		SSHDConfigPath: filepath.Join(t.TempDir(), "nonexistent"),
		ProbeNFT:       func(context.Context) (bool, string, string) { return true, "", "" },
	}
	resp := sc.Scan(context.Background(), nil, nil)
	if !resp.Available || resp.Reason != "ssh_unknown" || len(resp.SSHPorts) != 0 {
		t.Fatalf("expected ssh_unknown when no ssh detected, got %+v", resp)
	}
}

func TestScannerSystemdDropInAndIgnoreNonListeningEstablishedSSH(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	netDir := filepath.Join(procRoot, "net")
	_ = os.MkdirAll(netDir, 0o755)

	// 08B9 = 2233 (systemd socket LISTEN, via ssh.socket.d/override.conf)
	// D431 = 54321 (sshd ESTABLISHED 临时出站/转发端口，未监听，不应计入 SSHPorts)
	tcpContent := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:08B9 00000000:0000 0A 0:0 0:0 0 0 0 3001
   1: 0A000001:D431 0A000002:01BB 01 0:0 0:0 0 0 0 3002
`
	_ = os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0o644)

	makeProc := func(pid, comm, inode string) {
		pdir := filepath.Join(procRoot, pid)
		fdDir := filepath.Join(pdir, "fd")
		_ = os.MkdirAll(fdDir, 0o755)
		_ = os.WriteFile(filepath.Join(pdir, "comm"), []byte(comm+"\n"), 0o644)
		_ = os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, "3"))
	}
	makeProc("1", "systemd", "3001")
	makeProc("500", "sshd", "3002")

	genDir := filepath.Join(root, "run", "systemd", "generator")
	dropInDir := filepath.Join(genDir, "ssh.socket.d")
	_ = os.MkdirAll(dropInDir, 0o755)
	_ = os.WriteFile(filepath.Join(dropInDir, "override.conf"), []byte("[Socket]\nListenStream=0.0.0.0:2233\n"), 0o644)

	sc := &Scanner{
		ProcRoot:        procRoot,
		SSHDConfigPath:  filepath.Join(root, "none"),
		SystemdUnitDirs: []string{genDir},
		ProbeNFT:        func(context.Context) (bool, string, string) { return true, "", "" },
	}
	got := sc.DetectSSHPorts()
	if !slices.Equal(got, []int{2233}) {
		t.Fatalf("expected only [2233] (ignoring non-listening established port 54321), got %v", got)
	}
}
