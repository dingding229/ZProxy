package snell

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

// A01：DNSCache.Lookup 与 Set 并发访问同一 (slot, ip) 在 -race 下不得出现 DATA RACE。
func TestFinal_A01_DNSCacheLookupSetDataRace(t *testing.T) {
	c := NewDNSCache(128)
	c.Set(1, "93.184.216.34", "example.com", time.Minute)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				c.Set(1, "93.184.216.34", "updated.example.com", time.Minute)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			_ = c.Lookup(1, "93.184.216.34")
		}
		close(stop)
	}()
	wg.Wait()
}

// A02：CollectTraffic 锁外读计数器期间端口被移除，不得重复累加全生命周期累计流量，也不得把已删端口写回 prevCounter。
func TestFinal_A02_SnellCollectTrafficDoubleCountOnConcurrentRemove(t *testing.T) {
	st := stats.New()
	m := NewManager(t.TempDir(), BinPaths{}, nil, st, nil)

	readStarted := make(chan struct{})
	releaseRead := make(chan struct{})
	m.nftMgr = nft.NewWithRunner(funcRunner(func(ctx context.Context, stdin string, args ...string) ([]byte, error) {
		close(readStarted)
		<-releaseRead
		return []byte(`{"nftables":[{"counter":{"name":"snell_in_10001","bytes":1000}},{"counter":{"name":"snell_out_10001","bytes":2000}}]}`), nil
	}), nil)

	m.mu.Lock()
	m.portOwners[10001] = portOwner{tag: "snell-1", userID: 7}
	m.prevCounter[10001] = nft.PortCounter{UpBytes: 1000, DownBytes: 2000}
	m.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		m.CollectTraffic(context.Background())
	}()

	<-readStarted
	// 在 CollectTraffic 锁外读取期间移除端口 10001
	m.mu.Lock()
	delete(m.portOwners, 10001)
	delete(m.prevCounter, 10001)
	m.mu.Unlock()
	close(releaseRead)
	<-done

	snap := st.Snapshot()
	if len(snap) != 0 {
		t.Fatalf("A02 reproduced: removed port double-counted into stats: %+v", snap)
	}
	m.mu.Lock()
	_, leaked := m.prevCounter[10001]
	m.mu.Unlock()
	if leaked {
		t.Fatalf("A02 reproduced: removed port 10001 leaked back into prevCounter")
	}
}

// A06：Detach() 必须在调用 m.runCancel() 之前置位所有 p.detached=true，防止误杀绑定到 m.runCtx 的子进程。
func TestFinal_A06_DetachSetsDetachedBeforeRunCancel(t *testing.T) {
	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, nil)
	runCtx, runCancel := context.WithCancel(context.Background())
	m.runCtx = runCtx
	m.runCancel = runCancel

	sawDetached := make(chan bool, 1)
	up := &userProc{
		spec: desiredProc{configPath: filepath.Join(t.TempDir(), "u1.conf")},
		cancel: func() {},
		done: make(chan struct{}),
	}
	go func() {
		<-runCtx.Done()
		sawDetached <- up.detached.Load()
		close(up.done)
	}()

	m.mu.Lock()
	m.procs[procKey{tag: "snell-1", userID: 1}] = up
	m.mu.Unlock()

	m.Detach()
	if got := <-sawDetached; !got {
		t.Fatalf("A06 reproduced: runCtx cancelled before p.detached was set to true")
	}
}

// A07：Linux NFNLGRP_CONNTRACK_UPDATE 消息类型为 IPCTNL_MSG_CT_NEW (0)，进入 closing 状态时必须记录 endTime。
func TestFinal_A07_ConntrackUpdateAsMsgCTNewRecordsTCPClosingEndTime(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	curNow := t0
	var gotDur int64
	ft := NewFlowTracker(100, 30*time.Second, 180*time.Second, func(rec CompletedFlow) {
		gotDur = rec.DurationMs
	})
	ft.nowFn = func() time.Time { return curNow }

	dstIP := netip.MustParseAddr("93.184.216.34")
	srcIP := netip.MustParseAddr("10.0.0.2")
	mark := uint32(AuditMarkPrefix | 1)

	// 1. NEW (ESTABLISHED = 3)
	ft.HandleEvent(ConntrackEvent{
		MsgType:  ipctnlMsgCTNew,
		ID:       42,
		Mark:     mark,
		Proto:    6,
		TCPState: 3,
		SrcIP:    srcIP,
		SrcPort:  40000,
		DstIP:    dstIP,
		DstPort:  443,
	})
	// 2. 2s 后内核以 ipctnlMsgCTNew (0) 发送 NFNLGRP_CONNTRACK_UPDATE（进入 TIME_WAIT）
	curNow = t0.Add(2 * time.Second)
	ft.HandleEvent(ConntrackEvent{
		MsgType:  ipctnlMsgCTNew,
		ID:       42,
		Mark:     mark,
		Proto:    6,
		TCPState: tcpConntrackTimeWait,
		SrcIP:    srcIP,
		SrcPort:  40000,
		DstIP:    dstIP,
		DstPort:  443,
	})
	// 3. 120s 后 DESTROY
	curNow = t0.Add(122 * time.Second)
	ft.HandleEvent(ConntrackEvent{
		MsgType:  ipctnlMsgCTDelete,
		ID:       42,
		Mark:     mark,
		Proto:    6,
		TCPState: tcpConntrackTimeWait,
		SrcIP:    srcIP,
		SrcPort:  40000,
		DstIP:    dstIP,
		DstPort:  443,
	})

	if gotDur != 2000 {
		t.Fatalf("A07 reproduced: expected DurationMs=2000 (excluding 120s TIME_WAIT), got %d", gotDur)
	}
}

// A08：zproxy_audit nft 规则必须在 BlockCIDRsV4 / BlockPorts drop 之前放行用户自身本地审计 DNS。
func TestFinal_A08_AuditNFTAllowsLocalDNSBeforeDrop(t *testing.T) {
	script := buildAuditNFTScript([]auditNFTRule{
		{
			UID:          3000000001,
			CTMark:       AuditMarkPrefix | 1,
			DNSIP:        "127.18.0.1",
			BlockCIDRsV4: []string{"127.0.0.0/8"},
			BlockPorts:   []string{"53"},
		},
		{
			UID:          3000000002,
			CTMark:       AuditMarkPrefix | 2,
			DNSIP:        "127.18.0.2",
			FallbackPort: 53002,
			BlockCIDRsV4: []string{"127.0.0.0/8"},
			BlockPorts:   []string{"53", "53002"},
		},
	}, auditNFTSniffConfig{})

	// 用户 1：放行 127.18.0.1:53 必须出现在 drop 之前
	allow1 := "meta skuid 3000000001 ip daddr 127.18.0.1 udp dport 53 accept"
	drop1 := "meta skuid 3000000001 ip daddr { 127.0.0.0/8 } drop"
	iAllow1 := strings.Index(script, allow1)
	iDrop1 := strings.Index(script, drop1)
	if iAllow1 < 0 || iDrop1 < 0 || iAllow1 > iDrop1 {
		t.Fatalf("A08 reproduced (direct :53): expected %q before %q in:\n%s", allow1, drop1, script)
	}

	// 用户 2：放行 127.0.0.1:53002 必须出现在 drop 之前
	allow2 := "meta skuid 3000000002 ip daddr 127.0.0.1 udp dport 53002 accept"
	drop2 := "meta skuid 3000000002 ip daddr { 127.0.0.0/8 } drop"
	iAllow2 := strings.Index(script, allow2)
	iDrop2 := strings.Index(script, drop2)
	if iAllow2 < 0 || iDrop2 < 0 || iAllow2 > iDrop2 {
		t.Fatalf("A08 reproduced (fallback port): expected %q before %q in:\n%s", allow2, drop2, script)
	}
}

// A09：StartUserDNSProxy 立即 Close 不得泄漏底层套接字（关闭后同端口应立即可重新绑定）。
func TestFinal_A09_UserDNSProxyImmediateCloseReleasesSocket(t *testing.T) {
	cache := NewDNSCache(64)
	for i := 0; i < 20; i++ {
		p, err := StartUserDNSProxy(uint32(100+i), "127.18.99.1", []string{"1.1.1.1:53"}, cache, nil)
		if err != nil {
			t.Fatalf("StartUserDNSProxy iter %d: %v", i, err)
		}
		fb := p.FallbackPort()
		p.Close()
		if fb > 0 {
			pc, berr := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", itoa(fb)))
			if berr != nil {
				t.Fatalf("A09 reproduced: fallback udp port %d still bound after Close: %v", fb, berr)
			}
			_ = pc.Close()
		}
	}
}

// A10：审计用户目录 userDir 归 root:auditGID 0750（禁止 auditUID 写），且配置文件在重命名前以 0640 授权。
func TestFinal_A10_AuditUserDirNotWritableByAuditUID(t *testing.T) {
	origCheck := checkRootOwnerFn
	checkRootOwnerFn = func(fi os.FileInfo) error { return nil }
	t.Cleanup(func() { checkRootOwnerFn = origCheck })

	base, err := os.MkdirTemp("", "zproxy-a10-test-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatalf("chmod base: %v", err)
	}
	workRoot := filepath.Join(base, "audit-root")
	tagDir := filepath.Join(workRoot, "snell-1")
	userDir := filepath.Join(tagDir, "u-1")
	cfgPath := filepath.Join(userDir, "user-1.conf")

	err = writeConfigFileForSpec(desiredProc{
		configPath:   cfgPath,
		configText:   "[snell-server]\nlisten = 0.0.0.0:30001\npsk = test\n",
		auditEnabled: true,
		auditUID:     uint32(os.Getuid()),
		auditGID:     uint32(os.Getgid()),
	})
	if err != nil {
		t.Fatalf("writeConfigFileForSpec: %v", err)
	}
	fi, err := os.Lstat(userDir)
	if err != nil {
		t.Fatalf("lstat userDir: %v", err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Fatalf("A10 reproduced: userDir perm = %o, want 0750 (root:auditGID, not writable by auditUID)", fi.Mode().Perm())
	}
	cfi, err := os.Lstat(cfgPath)
	if err != nil {
		t.Fatalf("lstat cfgPath: %v", err)
	}
	if cfi.Mode().Perm() != 0o640 {
		t.Fatalf("A10 reproduced: cfgPath perm = %o, want 0640", cfi.Mode().Perm())
	}
}

// A13：ShadowTLS 启用且外部端口 < 1024 但 internalPort >= 1024 时，不得给 snell-server 授予 CAP_NET_BIND_SERVICE。
func TestFinal_A13_ShadowTLSDoesNotGrantCapNetBindService(t *testing.T) {
	cmd := exec.Command("/bin/true")
	configureAuditProcess(cmd, desiredProc{
		port:         443,
		internalPort: 45678,
		shadowTLS:    &wire.ShadowTLSSettings{Handshake: "example.com:443"},
		auditEnabled: true,
		auditUID:     3000000001,
		auditGID:     3000000001,
	})
	if cmd.SysProcAttr != nil && len(cmd.SysProcAttr.AmbientCaps) > 0 {
		t.Fatalf("A13 reproduced: ShadowTLS snell-server listening on high internalPort 45678 should not receive AmbientCaps, got %v", cmd.SysProcAttr.AmbientCaps)
	}
}

type funcRunner func(ctx context.Context, stdin string, args ...string) ([]byte, error)

func (f funcRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	return f(ctx, stdin, args...)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
