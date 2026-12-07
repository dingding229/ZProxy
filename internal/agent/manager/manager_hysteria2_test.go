package manager_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/nft"
	_ "zproxy/internal/core/hysteria2"
	"zproxy/internal/wire"
)

type stubNFTRunner struct {
	calls []string
	err   error
}

func (s *stubNFTRunner) Run(_ context.Context, stdin string, _ ...string) ([]byte, error) {
	s.calls = append(s.calls, stdin)
	return nil, s.err
}

func genTestCertPEM(t *testing.T, cn string, serial int64) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestManagerHysteria2CertHotReloadAndNFTWarning(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := manager.New(t.TempDir(), log)
	defer mgr.Close()

	// 1. 注入无权限 nft runner：端口跳跃不可用时，config.result 报告 warning，但 OK=true 且入站照常运行
	runner := &stubNFTRunner{err: nft.ErrNoPermission}
	mgr.SetNFTManager(nft.NewWithRunner(runner, log))

	cert1, key1 := genTestCertPEM(t, "c1.test", 1)
	cert2, key2 := genTestCertPEM(t, "c2.test", 2)

	// 找一个空闲 UDP 端口
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	s1, _ := json.Marshal(wire.Hysteria2Settings{
		CertPEM:      cert1,
		KeyPEM:       key1,
		UDP:          true,
		PortHopStart: 25000,
		PortHopEnd:   25010,
	})
	ctx := context.Background()
	res1 := mgr.Apply(ctx, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{{
			Tag:      "hy2-a",
			Protocol: wire.ProtoHysteria2,
			Listen:   "127.0.0.1",
			Port:     port,
			Settings: s1,
			Users:    []wire.UserCred{{ID: 1, Name: "u1", Password: "p1"}},
		}},
	})
	if !res1.OK {
		t.Fatalf("expected OK=true when only nft warning occurred, got %+v", res1)
	}
	if len(res1.Errors) != 1 || res1.Errors[0].Tag != "hy2-a" || !strings.Contains(res1.Errors[0].Error, "warning: port hopping unavailable") {
		t.Fatalf("expected port hopping warning in ConfigResult.Errors, got %+v", res1.Errors)
	}

	// 2. 切换为正常 nft runner，仅更换证书：应触发热替换且 nft 同步成功、无 warning
	runner.err = nil
	s2, _ := json.Marshal(wire.Hysteria2Settings{
		CertPEM:      cert2,
		KeyPEM:       key2,
		UDP:          true,
		PortHopStart: 25000,
		PortHopEnd:   25010,
	})
	res2 := mgr.Apply(ctx, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{{
			Tag:      "hy2-a",
			Protocol: wire.ProtoHysteria2,
			Listen:   "127.0.0.1",
			Port:     port,
			Settings: s2,
			Users:    []wire.UserCred{{ID: 1, Name: "u1", Password: "p1"}},
		}},
	})
	if !res2.OK || len(res2.Errors) != 0 {
		t.Fatalf("expected clean cert hot reload + nft sync, got %+v", res2)
	}
	if len(runner.calls) < 2 || !strings.Contains(runner.calls[len(runner.calls)-1], "udp dport 25000-25010 redirect to :") {
		t.Fatalf("expected nft redirect rule in calls, got %+v", runner.calls)
	}
}
