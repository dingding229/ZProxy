package diag

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/snell"
	"zproxy/internal/wire"
)

func makeSelfSignedCertPEM(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "diag.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func findItem(t *testing.T, items []wire.DiagItem, id string) wire.DiagItem {
	t.Helper()
	for _, it := range items {
		if it.ID == id {
			return it
		}
	}
	t.Fatalf("diag item %q not found in %+v", id, items)
	return wire.DiagItem{}
}

func TestDiagAllChecksHealthyAndSnellAudit(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tmpDir := t.TempDir()
	alDir := filepath.Join(tmpDir, "access")
	geoDir := filepath.Join(tmpDir, "geodata")
	_ = os.MkdirAll(alDir, 0o755)
	_ = os.MkdirAll(geoDir, 0o755)
	_ = os.WriteFile(filepath.Join(alDir, "access-20261210.log"), []byte(`{"time":"2026-12-10T12:00:00Z"}`+"\n"), 0o600)
	geoIPPath := filepath.Join(geoDir, "geoip-abc.dat")
	_ = os.WriteFile(geoIPPath, []byte("geoip-data"), 0o644)

	validCert := makeSelfSignedCertPEM(t, now.Add(-24*time.Hour), now.Add(60*24*time.Hour))
	validSettings, _ := json.Marshal(map[string]any{"security": map[string]any{"tls": map[string]any{"cert_pem": validCert}}})

	deps := Deps{
		AgentVersion:      "0.0.11",
		ProtocolVersion:   1,
		HasMasterClock:    true,
		MasterClockOffset: 1500 * time.Millisecond,
		Now:               func() time.Time { return now },
		GetEUID:           func() int { return 0 },
		CollectSysInfo:    func() wire.SysInfo { return wire.SysInfo{OS: "Debian 12", Kernel: "6.1.0", Arch: "amd64"} },
		StatFS: func(_ string) (FSStat, error) {
			return FSStat{TotalBytes: 40 << 30, AvailBytes: 20 << 30, TotalFiles: 1000000, FreeFiles: 800000}, nil
		},
		ReadMem: func() (MemStat, error) {
			return MemStat{TotalBytes: 4 << 30, AvailableBytes: 2 << 30}, nil
		},
		ListListeningPorts: func() (ListeningPorts, error) {
			return ListeningPorts{
				TCP: map[int]bool{443: true, 30001: true},
				UDP: map[int]bool{8443: true},
			}, nil
		},
		ReadFile: func(path string) ([]byte, error) {
			return []byte("1\n"), nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return []byte("table inet zproxy_audit {}"), nil
		},
		CanAuditUIDExec:  func(_ string) bool { return true },
		CheckSafeRootDir: func(_ string) error { return nil },
		ManagerSnap: manager.DiagSnapshot{
			DataDir:           tmpDir,
			Revision:          5,
			AccessLogDir:      alDir,
			AccessLogKeepDays: 7,
			GeoDataDir:        geoDir,
			GeoDataSpec:       &wire.GeoDataSpec{GeoIP: &wire.GeoFile{SHA256: "abc"}},
			GeoFiles:          map[string]string{"geoip": geoIPPath},
			Inbounds: []wire.InboundSpec{
				{Tag: "vless-443", Protocol: wire.ProtoVLESS, Port: 443, Settings: validSettings},
				{Tag: "hy2-8443", Protocol: wire.ProtoHysteria2, Port: 8443},
			},
			SnellDiag: snell.DiagInfo{
				HasAuditInbound: true,
				AuditWorkDir:    filepath.Join(tmpDir, "audit-work"),
				ManagedProcs: []snell.ProcDiagInfo{
					{Tag: "snell-1", UserID: 1, Port: 30001, PID: 1234, Alive: true, AuditEnabled: true, BinPath: "/usr/local/bin/snell-v6"},
				},
			},
			LastConfigResult: &wire.ConfigResult{Revision: 5, OK: true},
		},
	}

	resp := Run(context.Background(), wire.DiagRun{}, deps)
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	for _, it := range resp.Items {
		if it.Status != wire.DiagStatusOK {
			t.Errorf("expected all ok, got %s=%s (%s)", it.ID, it.Status, it.Detail)
		}
	}
	// Ensure snell_audit checks are present when HasAuditInbound is true
	_ = findItem(t, resp.Items, "snell_audit.nft")
	_ = findItem(t, resp.Items, "snell_audit.today_log")
	_ = findItem(t, resp.Items, "cert.expiry")
}

func TestDiagWarningsFailuresHintsAndCertThresholds(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	expiringCert := makeSelfSignedCertPEM(t, now.Add(-24*time.Hour), now.Add(5*24*time.Hour))
	expiredCert := makeSelfSignedCertPEM(t, now.Add(-48*time.Hour), now.Add(-2*time.Hour))
	expiringSettings, _ := json.Marshal(map[string]any{"cert_pem": expiringCert})
	expiredSettings, _ := json.Marshal(map[string]any{"cert_pem": expiredCert})

	baseDeps := Deps{
		AgentVersion:      "0.0.11",
		ProtocolVersion:   1,
		HasMasterClock:    true,
		MasterClockOffset: 45 * time.Second,
		Now:               func() time.Time { return now },
		GetEUID:           func() int { return 1000 },
		CollectSysInfo:    func() wire.SysInfo { return wire.SysInfo{OS: "Ubuntu", Kernel: "6.8", Arch: "amd64"} },
		StatFS: func(_ string) (FSStat, error) {
			return FSStat{TotalBytes: 10 << 30, AvailBytes: 100 << 20, TotalFiles: 1000, FreeFiles: 20}, nil
		},
		ReadMem: func() (MemStat, error) {
			return MemStat{TotalBytes: 1 << 30, AvailableBytes: 100 << 20}, nil // ~9.7% -> warn
		},
		ListListeningPorts: func() (ListeningPorts, error) {
			return ListeningPorts{TCP: map[int]bool{}, UDP: map[int]bool{}}, nil
		},
		ReadFile: func(_ string) ([]byte, error) { return []byte("0\n"), nil },
		RunCmd: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("No such file or directory"), errors.New("exit status 1")
		},
		CanAuditUIDExec:  func(_ string) bool { return false },
		CheckSafeRootDir: func(_ string) error { return errors.New("dir is a symlink") },
		ManagerSnap: manager.DiagSnapshot{
			DataDir:      t.TempDir(),
			AccessLogDir: t.TempDir(),
			Inbounds: []wire.InboundSpec{
				{Tag: "vless-expiring", Protocol: wire.ProtoVLESS, Port: 443, Settings: expiringSettings},
			},
			SnellDiag: snell.DiagInfo{
				HasAuditInbound: true,
				AuditWorkDir:    "/tmp/bad",
				OrphanPIDs:      []int{9999},
				ManagedProcs: []snell.ProcDiagInfo{
					{Tag: "snell-1", UserID: 1, Port: 30001, PID: 0, Alive: false, AuditEnabled: true, BinPath: "/root/snell-v6"},
				},
			},
		},
	}

	resp := Run(context.Background(), wire.DiagRun{}, baseDeps)
	expectStatus := map[string]string{
		"env.uid":               wire.DiagStatusWarn,
		"env.clock_skew":        wire.DiagStatusFail,
		"resource.disk":         wire.DiagStatusFail,
		"resource.memory":       wire.DiagStatusWarn,
		"inbound.ports":         wire.DiagStatusFail,
		"inbound.processes":     wire.DiagStatusFail,
		"snell_audit.nft":       wire.DiagStatusFail,
		"snell_audit.sysctl":    wire.DiagStatusWarn,
		"snell_audit.binary":    wire.DiagStatusFail,
		"snell_audit.workdir":   wire.DiagStatusFail,
		"snell_audit.orphans":   wire.DiagStatusWarn,
		"snell_audit.today_log": wire.DiagStatusWarn,
		"cert.expiry":           wire.DiagStatusWarn,
	}
	for id, want := range expectStatus {
		it := findItem(t, resp.Items, id)
		if it.Status != want {
			t.Errorf("%s status = %q, want %q (detail=%q)", id, it.Status, want, it.Detail)
		}
		if (want == wire.DiagStatusWarn || want == wire.DiagStatusFail) && it.Hint == "" {
			t.Errorf("%s missing actionable Hint", id)
		}
	}

	// Expired cert -> fail
	baseDeps.ManagerSnap.Inbounds = []wire.InboundSpec{
		{Tag: "vless-expired", Protocol: wire.ProtoVLESS, Port: 443, Settings: expiredSettings},
	}
	resp2 := Run(context.Background(), wire.DiagRun{Checks: []string{"cert.expiry"}}, baseDeps)
	if len(resp2.Items) != 1 || resp2.Items[0].Status != wire.DiagStatusFail {
		t.Fatalf("expected expired cert fail, got %+v", resp2.Items)
	}
}

func TestDiagPanicIsolationTimeoutAndFilter(t *testing.T) {
	deps := Deps{
		AgentVersion:    "0.0.11",
		ProtocolVersion: 1,
		ItemTimeout:     80 * time.Millisecond,
		TotalTimeout:    2 * time.Second,
		GetEUID:         func() int { return 0 },
		CollectSysInfo:  func() wire.SysInfo { return wire.SysInfo{OS: "Linux", Kernel: "6.1", Arch: "amd64"} },
		StatFS: func(_ string) (FSStat, error) {
			return FSStat{TotalBytes: 20 << 30, AvailBytes: 15 << 30, TotalFiles: 1000, FreeFiles: 900}, nil
		},
		ReadMem: func() (MemStat, error) {
			panic("simulated mem panic")
		},
		RunCmd: func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
				return []byte("late"), nil
			}
		},
		CanAuditUIDExec:  func(_ string) bool { return true },
		CheckSafeRootDir: func(_ string) error { return nil },
		ManagerSnap: manager.DiagSnapshot{
			DataDir: t.TempDir(),
			SnellDiag: snell.DiagInfo{
				HasAuditInbound: true,
			},
		},
	}

	resp := Run(context.Background(), wire.DiagRun{Checks: []string{"env.uid", "resource.memory", "snell_audit.nft"}}, deps)
	if len(resp.Items) != 3 {
		t.Fatalf("expected 3 filtered items, got %d: %+v", len(resp.Items), resp.Items)
	}
	if findItem(t, resp.Items, "env.uid").Status != wire.DiagStatusOK {
		t.Fatalf("env.uid should succeed despite other checks panicking/timing out")
	}
	mem := findItem(t, resp.Items, "resource.memory")
	if mem.Status != wire.DiagStatusFail || mem.Hint == "" {
		t.Fatalf("panicking check should be isolated as fail with hint: %+v", mem)
	}
	nft := findItem(t, resp.Items, "snell_audit.nft")
	if nft.Status != wire.DiagStatusFail || nft.Hint == "" {
		t.Fatalf("timed out check should return fail with hint: %+v", nft)
	}
}
