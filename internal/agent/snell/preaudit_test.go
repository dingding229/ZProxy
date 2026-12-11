package snell

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"zproxy/internal/wire"
)

func TestDiffProcsUpdatesShadowTLSExternalPort(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, log)
	defer m.Close()

	key := procKey{tag: "snell-stls", userID: 7}
	var sameHash [32]byte
	sameHash[0] = 0x42
	stlsOld := &wire.ShadowTLSSettings{Enabled: true, Version: 3, Handshake: "a.example.com:443"}
	stlsNew := &wire.ShadowTLSSettings{Enabled: true, Version: 3, Handshake: "b.example.com:443"}

	cur := &userProc{
		spec: desiredProc{
			key:             key,
			port:            30001,
			hash:            sameHash,
			internalPort:    45678,
			shadowTLS:       stlsOld,
			shadowTLSListen: "0.0.0.0",
			shadowTLSUser:   "u7",
			shadowTLSPass:   "p1",
		},
	}
	m.mu.Lock()
	m.procs[key] = cur
	desired := map[procKey]desiredProc{
		key: {
			key:             key,
			port:            30002,
			hash:            sameHash,
			internalPort:    45678,
			shadowTLS:       stlsNew,
			shadowTLSListen: "::",
			shadowTLSUser:   "u7",
			shadowTLSPass:   "p2",
		},
	}
	toStop, toStart := m.diffProcsLocked(desired)
	m.mu.Unlock()

	if len(toStop) != 0 || len(toStart) != 0 {
		t.Fatalf("expected in-place update without restarting snell-server, got toStop=%d toStart=%d", len(toStop), len(toStart))
	}
	gotSpec := cur.getSpec()
	if gotSpec.port != 30002 {
		t.Fatalf("expected updated external port 30002, got %d", gotSpec.port)
	}
	if gotSpec.shadowTLSPass != "p2" || gotSpec.shadowTLSListen != "::" || gotSpec.shadowTLS.Handshake != "b.example.com:443" {
		t.Fatalf("expected updated shadowtls fields, got %+v", gotSpec)
	}
	tcpPorts, _ := m.ListeningPorts()
	if len(tcpPorts) != 1 || tcpPorts[0] != 30002 {
		t.Fatalf("ListeningPorts() = %v, want [30002]", tcpPorts)
	}
}

func TestCleanupOrphanPIDsKeepsFallbackRunningProc(t *testing.T) {
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(tmp, BinPaths{}, nil, nil, log)
	defer m.Close()

	plainCfg := filepath.Join(tmp, "snell", "in-1", "user-1.conf")
	auditCfg := filepath.Join(tmp, "audit", "in-1", "u-1", "user-1.conf")
	if err := os.MkdirAll(filepath.Dir(plainCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePIDRecord(plainCfg, pidRecord{PID: 999999, BinPath: "/nonexistent", ConfigPath: plainCfg}); err != nil {
		t.Fatal(err)
	}

	key := procKey{tag: "in-1", userID: 1}
	m.mu.Lock()
	m.procs[key] = &userProc{
		spec: desiredProc{
			key:        key,
			configPath: plainCfg, // 降级后实际运行在 plainCfg
		},
	}
	m.mu.Unlock()

	// desired 仍指向 auditCfg（开启 AccessLog）
	desired := map[procKey]desiredProc{
		key: {
			key:        key,
			configPath: auditCfg,
		},
	}
	m.cleanupOrphanPIDsAll(filepath.Join(tmp, "audit"), desired)

	if _, ok := readPIDRecord(plainCfg); !ok {
		t.Fatalf("cleanupOrphanPIDsAll removed active fallback process pid record")
	}
}

func TestSnellFallbackWarningClearedOnRemove(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, log)
	defer m.Close()

	key := procKey{tag: "in-1", userID: 1}
	m.setRuntimeWarn(key, "warning: audit fallback", true)
	if len(m.RuntimeWarnings()) != 1 {
		t.Fatalf("expected 1 fallback warning")
	}

	// 模拟进程被 Apply 停止移除
	done := make(chan struct{})
	close(done)
	m.mu.Lock()
	m.procs[key] = &userProc{
		spec: desiredProc{key: key, configPath: filepath.Join(t.TempDir(), "u.conf")},
		done: done,
	}
	m.mu.Unlock()

	m.Apply(context.Background(), nil)
	if warns := m.RuntimeWarnings(); len(warns) != 0 {
		t.Fatalf("expected fallback warning cleared after user removed, got %+v", warns)
	}
}

func TestParseLoopbackPortFromConf(t *testing.T) {
	p := filepath.Join(t.TempDir(), "user-1.conf")
	content := "[snell-server]\nlisten = 127.0.0.1:45678\npsk = secret\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := parseLoopbackPortFromConf(p); got != 45678 {
		t.Fatalf("parseLoopbackPortFromConf = %d, want 45678", got)
	}
}

func TestMergeOverlappingCIDRsAndPorts(t *testing.T) {
	cidrs := mergeOverlappingCIDRs([]string{"10.1.0.0/16", "10.0.0.0/8", "10.1.2.3", "192.168.1.1"})
	wantCIDRs := []string{"10.0.0.0/8", "192.168.1.1"}
	if !reflect.DeepEqual(cidrs, wantCIDRs) {
		t.Fatalf("mergeOverlappingCIDRs = %v, want %v", cidrs, wantCIDRs)
	}

	ports := mergeOverlappingPorts([]string{"80", "80-90", "91", "443", "443"})
	wantPorts := []string{"80-91", "443"}
	if !reflect.DeepEqual(ports, wantPorts) {
		t.Fatalf("mergeOverlappingPorts = %v, want %v", ports, wantPorts)
	}
}
