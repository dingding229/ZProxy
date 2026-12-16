package snell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

type toggleNFTRunner struct {
	mu          sync.Mutex
	avail       bool
	errOverride error
	counters    map[int]nft.PortCounter
	calls       int
	lastScript  string
	onApply     func(script string)
	onList      func()
}

func (r *toggleNFTRunner) setAvailable(avail bool) {
	r.mu.Lock()
	r.avail = avail
	r.errOverride = nil
	r.mu.Unlock()
}

func (r *toggleNFTRunner) setError(err error) {
	r.mu.Lock()
	r.errOverride = err
	r.mu.Unlock()
}

func (r *toggleNFTRunner) setCounter(port int, up, down uint64) {
	r.mu.Lock()
	if r.counters == nil {
		r.counters = make(map[int]nft.PortCounter)
	}
	r.counters[port] = nft.PortCounter{Port: port, UpBytes: up, DownBytes: down}
	r.mu.Unlock()
}

func (r *toggleNFTRunner) getLastScript() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastScript
}

func (r *toggleNFTRunner) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls++
	avail := r.avail
	errOv := r.errOverride
	onApply := r.onApply
	onList := r.onList
	r.mu.Unlock()

	if errOv != nil {
		return nil, errOv
	}
	if !avail {
		return nil, nft.ErrUnavailable
	}
	if len(args) >= 4 && args[0] == "-j" && args[1] == "list" && args[2] == "counters" {
		if onList != nil {
			onList()
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		type counterObj struct {
			Table string `json:"table"`
			Name  string `json:"name"`
			Bytes uint64 `json:"bytes"`
		}
		type item struct {
			Counter *counterObj `json:"counter,omitempty"`
		}
		var list []item
		for port, c := range r.counters {
			list = append(list,
				item{Counter: &counterObj{Table: nft.TableName, Name: fmt.Sprintf("snell_in_%d", port), Bytes: c.UpBytes}},
				item{Counter: &counterObj{Table: nft.TableName, Name: fmt.Sprintf("snell_out_%d", port), Bytes: c.DownBytes}},
			)
		}
		raw, _ := json.Marshal(map[string]any{"nftables": list})
		return raw, nil
	}
	if len(args) >= 2 && args[0] == "-f" && args[1] == "-" {
		if onApply != nil {
			onApply(stdin)
		}
		r.mu.Lock()
		r.lastScript = stdin
		r.mu.Unlock()
	}
	return nil, nil
}

func TestSnellNFTAutoRecoverBaselineAndWarnClear(t *testing.T) {
	tmp := t.TempDir()
	// 构造一个假 snell-server（长期阻塞直到收到 SIGTERM）
	fakeBin := filepath.Join(tmp, "snell-server-v5")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	runner := &toggleNFTRunner{avail: false}
	// 模拟 nft 恢复时表上已有恢复前的历史字节（5000 up / 8000 down），绝不能被补记或重复计
	const snellPort = 39421
	runner.setCounter(snellPort, 5000, 8000)

	nm := nft.NewWithRunner(runner, nil)
	st := stats.New()
	mgr := NewManager(tmp, BinPaths{V5: fakeBin}, nm, st, nil)
	mgr.SetNFTRecoverBackoff(20*time.Millisecond, 60*time.Millisecond)
	defer mgr.Close()

	var warnChanges atomic.Int32
	mgr.SetOnRuntimeWarnChange(func() {
		warnChanges.Add(1)
	})

	spec := wire.InboundSpec{
		Tag:      "demo-snell",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     snellPort,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 42, Name: "demo-u42", PSK: "demo-psk-0123456789abcdef", Port: snellPort},
		},
	}

	fatals, _ := mgr.Apply(context.Background(), []wire.InboundSpec{spec})
	if len(fatals) != 0 {
		t.Fatalf("unexpected fatal errors: %+v", fatals)
	}

	// 1. nft 不可用时，RuntimeWarnings 必须包含 snell traffic accounting unavailable 告警
	warns := mgr.RuntimeWarnings()
	if len(warns) == 0 || !strings.Contains(warns[0].Error, "snell traffic accounting unavailable") {
		t.Fatalf("expected snell traffic accounting warning, got %+v", warns)
	}

	// 2. 恢复前采集流量应被跳过（不计入任何字节）
	mgr.CollectTraffic(context.Background())
	if snap := st.Snapshot(); len(snap) != 0 {
		t.Fatalf("expected 0 traffic before recovery, got %+v", snap)
	}

	// 3. 模拟管理员事后安装 nftables（不重启、不下发配置）
	runner.setAvailable(true)

	deadline := time.Now().Add(2 * time.Second)
	for len(mgr.RuntimeWarnings()) > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if rw := mgr.RuntimeWarnings(); len(rw) != 0 {
		t.Fatalf("expected RuntimeWarnings cleared after nft recovery, still got %+v", rw)
	}
	if warnChanges.Load() == 0 {
		t.Fatalf("expected onRuntimeWarnChange callback fired after recovery")
	}

	// 4. 恢复后立即采集：基线 5000/8000 不得补记
	mgr.CollectTraffic(context.Background())
	if snap := st.Snapshot(); len(snap) != 0 {
		t.Fatalf("pre-recovery baseline bytes must NOT be accounted, got %+v", snap)
	}

	// 5. 恢复后的新增流量（+1200 up / +3400 down）必须准确计入用户 42
	runner.setCounter(snellPort, 6200, 11400)
	mgr.CollectTraffic(context.Background())
	snap := st.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 traffic entry after recovery delta, got %+v", snap)
	}
	if snap[0].UserID != 42 || snap[0].InboundTag != "demo-snell" || snap[0].Up != 1200 || snap[0].Down != 3400 {
		t.Fatalf("unexpected traffic delta: %+v, want user=42 up=1200 down=3400", snap[0])
	}
}

func TestSnellNFTAutoRecoverStopsCleanlyOnClose(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "snell-server-v5")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	runner := &toggleNFTRunner{avail: false}
	nm := nft.NewWithRunner(runner, nil)
	mgr := NewManager(tmp, BinPaths{V5: fakeBin}, nm, stats.New(), nil)
	mgr.SetNFTRecoverBackoff(10*time.Millisecond, 50*time.Millisecond)

	spec := wire.InboundSpec{
		Tag:      "demo-snell-close",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     39422,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 7, Name: "demo-u7", PSK: "demo-psk-close-0123456789", Port: 39422},
		},
	}
	_, _ = mgr.Apply(context.Background(), []wire.InboundSpec{spec})
	time.Sleep(30 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		mgr.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Close timed out waiting for nft recovery loop to exit")
	}
}

type capturedLog struct {
	level slog.Level
	msg   string
}

type captureLogHandler struct {
	mu      sync.Mutex
	records []capturedLog
}

func (h *captureLogHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (h *captureLogHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, capturedLog{level: r.Level, msg: r.Message})
	h.mu.Unlock()
	return nil
}
func (h *captureLogHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureLogHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureLogHandler) count(level slog.Level, substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, rec := range h.records {
		if rec.level == level && strings.Contains(rec.msg, substr) {
			n++
		}
	}
	return n
}

func TestSnellNFTApplyAndRecoverSerializedNoStaleOverwrite(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "snell-server-v5")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	const oldPort = 39501
	const newPort = 39502

	// 拦截 audit nft 同步以记录每次下发的 UID 列表
	origSyncAudit := syncAuditNFTFn
	origCleanupAudit := cleanupAuditNFTFn
	t.Cleanup(func() {
		syncAuditNFTFn = origSyncAudit
		cleanupAuditNFTFn = origCleanupAudit
	})
	var auditMu sync.Mutex
	var lastAuditRules []auditNFTRule
	syncAuditNFTFn = func(_ context.Context, rules []auditNFTRule, _ auditNFTSniffConfig) error {
		auditMu.Lock()
		lastAuditRules = append([]auditNFTRule(nil), rules...)
		auditMu.Unlock()
		return nil
	}
	cleanupAuditNFTFn = func(_ context.Context) error {
		auditMu.Lock()
		lastAuditRules = nil
		auditMu.Unlock()
		return nil
	}

	runner := &toggleNFTRunner{avail: false}
	nm := nft.NewWithRunner(runner, nil)
	mgr := NewManager(tmp, BinPaths{V5: fakeBin}, nm, stats.New(), nil)
	// 用较长退避，由测试手动精确触发 tryRecoverNFT，确保 100% 确定性
	mgr.SetNFTRecoverBackoff(10*time.Second, 10*time.Second)
	defer mgr.Close()

	oldSpec := wire.InboundSpec{
		Tag:      "demo-snell-old",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     oldPort,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 101, Name: "demo-u101", PSK: "demo-psk-old-0123456789abc", Port: oldPort},
		},
	}
	if fatals, _ := mgr.Apply(context.Background(), []wire.InboundSpec{oldSpec}); len(fatals) != 0 {
		t.Fatalf("Apply oldSpec fatal: %+v", fatals)
	}

	// 准备可控的恢复写入阻塞点：恢复进入 EnsurePortRules 时卡住，等待测试触发新 Apply
	enteredRecoverWrite := make(chan struct{})
	releaseRecoverWrite := make(chan struct{})
	var blockedOnce atomic.Bool
	runner.mu.Lock()
	runner.avail = true
	runner.onApply = func(script string) {
		if strings.Contains(script, fmt.Sprintf("snell_in_%d", oldPort)) && blockedOnce.CompareAndSwap(false, true) {
			close(enteredRecoverWrite)
			<-releaseRecoverWrite
		}
	}
	runner.mu.Unlock()

	recoverDone := make(chan bool, 1)
	go func() {
		recoverDone <- mgr.tryRecoverNFT(context.Background())
	}()

	select {
	case <-enteredRecoverWrite:
	case <-time.After(3 * time.Second):
		t.Fatal("tryRecoverNFT did not reach EnsurePortRules")
	}

	// 恢复正卡在写入 oldPort，此时并发 Apply 切换到 newPort
	newSpec := wire.InboundSpec{
		Tag:      "demo-snell-new",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     newPort,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 202, Name: "demo-u202", PSK: "demo-psk-new-0123456789abc", Port: newPort},
		},
	}
	applyDone := make(chan struct{})
	go func() {
		defer close(applyDone)
		if fatals, _ := mgr.Apply(context.Background(), []wire.InboundSpec{newSpec}); len(fatals) != 0 {
			t.Errorf("Apply newSpec fatal: %+v", fatals)
		}
	}()

	// 给 Apply 一小段时间进入等待 nftSyncMu 状态，再放行恢复协程
	time.Sleep(40 * time.Millisecond)
	close(releaseRecoverWrite)

	select {
	case <-recoverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("tryRecoverNFT did not finish")
	}
	select {
	case <-applyDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Apply did not finish")
	}

	// 最终写入 nft 的规则必须是新端口，绝不能被旧恢复覆盖回 oldPort（允许 delete counter 清理 oldPort）
	lastScript := runner.getLastScript()
	if !strings.Contains(lastScript, fmt.Sprintf("add counter inet zproxy snell_in_%d", newPort)) ||
		!strings.Contains(lastScript, fmt.Sprintf("add rule inet zproxy snell_in tcp dport %d", newPort)) {
		t.Fatalf("expected final nft rules to add newPort %d, got:\n%s", newPort, lastScript)
	}
	if strings.Contains(lastScript, fmt.Sprintf("add counter inet zproxy snell_in_%d", oldPort)) ||
		strings.Contains(lastScript, fmt.Sprintf("add rule inet zproxy snell_in tcp dport %d", oldPort)) {
		t.Fatalf("stale oldPort %d must NOT be re-added in final nft rules, got:\n%s", oldPort, lastScript)
	}
	auditMu.Lock()
	if len(lastAuditRules) != 0 {
		t.Fatalf("expected no stale audit rules, got %+v", lastAuditRules)
	}
	auditMu.Unlock()
}

func TestSnellNFTRecoverLoopNoLostWakeup(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "snell-server-v5")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	const snellPort = 39505
	runner := &toggleNFTRunner{avail: false}
	nm := nft.NewWithRunner(runner, nil)
	mgr := NewManager(tmp, BinPaths{V5: fakeBin}, nm, stats.New(), nil)
	mgr.SetNFTRecoverBackoff(15*time.Millisecond, 40*time.Millisecond)
	defer mgr.Close()

	spec := wire.InboundSpec{
		Tag:      "demo-snell-wakeup",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     snellPort,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 88, Name: "demo-u88", PSK: "demo-psk-wakeup-0123456789", Port: snellPort},
		},
	}
	if fatals, _ := mgr.Apply(context.Background(), []wire.InboundSpec{spec}); len(fatals) != 0 {
		t.Fatalf("Apply fatal: %+v", fatals)
	}

	// 当第一次恢复即将成功返回（ListCounters 完成）时，在 loop 退出临界区前再次置 nftBroken=true
	// 并调用 ensureNFTRecoverLoop()；旧代码会丢失这次唤醒并退出循环。
	var injectedOnce atomic.Bool
	injectedCh := make(chan struct{})
	runner.mu.Lock()
	runner.onList = func() {
		if injectedOnce.CompareAndSwap(false, true) {
			runner.setAvailable(false)
			mgr.mu.Lock()
			mgr.nftBroken = true
			mgr.mu.Unlock()
			mgr.ensureNFTRecoverLoop()
			close(injectedCh)
		}
	}
	runner.avail = true
	runner.mu.Unlock()

	select {
	case <-injectedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first recovery attempt")
	}

	// 短暂等待后恢复 nft 可用：循环必须仍在运行并完成第二次恢复
	time.Sleep(50 * time.Millisecond)
	runner.setAvailable(true)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		broken := mgr.nftBroken
		mgr.mu.Unlock()
		if !broken {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("recovery loop lost wakeup: nftBroken remained true after nft became available again")
}

func TestSnellNFTTransientFailurePreservesTrafficDelta(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "snell-server-v5")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	const snellPort = 39511
	runner := &toggleNFTRunner{avail: true}
	runner.setCounter(snellPort, 1000, 2000)

	nm := nft.NewWithRunner(runner, nil)
	st := stats.New()
	mgr := NewManager(tmp, BinPaths{V5: fakeBin}, nm, st, nil)
	mgr.SetNFTRecoverBackoff(20*time.Millisecond, 50*time.Millisecond)
	defer mgr.Close()

	spec := wire.InboundSpec{
		Tag:      "demo-snell-transient",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     snellPort,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 55, Name: "demo-u55", PSK: "demo-psk-trans-0123456789a", Port: snellPort},
		},
	}
	if fatals, _ := mgr.Apply(context.Background(), []wire.InboundSpec{spec}); len(fatals) != 0 {
		t.Fatalf("initial Apply fatal: %+v", fatals)
	}

	// 正常产生第一段增量 (+500 / +800)
	runner.setCounter(snellPort, 1500, 2800)
	mgr.CollectTraffic(context.Background())
	if snap := st.Snapshot(); len(snap) != 1 || snap[0].Up != 500 || snap[0].Down != 800 {
		t.Fatalf("expected initial delta 500/800, got %+v", snap)
	}

	// 注入一次临时 nft 执行失败（非 nft 缺失，原有表和计数器仍在递增）
	runner.setError(errors.New("nft transient timeout"))
	_, _ = mgr.Apply(context.Background(), []wire.InboundSpec{spec})

	// 故障期间原有计数器继续累计 (+1000 / +2000)
	runner.setCounter(snellPort, 2500, 4800)

	// 故障解除，等待自动恢复完成
	runner.setAvailable(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		broken := mgr.nftBroken
		mgr.mu.Unlock()
		if !broken {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 恢复后采集必须把临时故障期间的 +1000 / +2000 完整计入，不丢不重
	mgr.CollectTraffic(context.Background())
	snap := st.Snapshot()
	if len(snap) != 1 || snap[0].UserID != 55 || snap[0].Up != 1000 || snap[0].Down != 2000 {
		t.Fatalf("expected transient failure traffic 1000/2000 preserved, got %+v", snap)
	}
	// 再次采集（计数器未变）不得重复计数
	mgr.CollectTraffic(context.Background())
	if dup := st.Snapshot(); len(dup) != 0 {
		t.Fatalf("expected 0 duplicate traffic, got %+v", dup)
	}
}

func TestSnellNFTRetryLogsWarnOnceAndInfoOnRecover(t *testing.T) {
	// 1. AuditController.Sync 连续失败 6 次：只记 1 次 WARN，恢复后记 1 次 INFO
	origSyncAudit := syncAuditNFTFn
	origCleanupAudit := cleanupAuditNFTFn
	t.Cleanup(func() {
		syncAuditNFTFn = origSyncAudit
		cleanupAuditNFTFn = origCleanupAudit
	})

	var failAudit atomic.Bool
	failAudit.Store(true)
	syncAuditNFTFn = func(_ context.Context, _ []auditNFTRule, _ auditNFTSniffConfig) error {
		if failAudit.Load() {
			return errors.New("nft: nft binary not found")
		}
		return nil
	}
	cleanupAuditNFTFn = func(_ context.Context) error { return nil }

	auditHandler := &captureLogHandler{}
	ac := NewAuditController(t.TempDir(), nil, slog.New(auditHandler))
	defer ac.Close()

	slot, err := ac.AllocateSlot("demo-snell-audit", 77)
	if err != nil {
		t.Fatalf("AllocateSlot: %v", err)
	}
	bindings := []auditUserBinding{{Tag: "demo-snell-audit", UserID: 77, Slot: slot}}
	for i := 0; i < 6; i++ {
		ac.Sync(context.Background(), bindings)
	}
	if got := auditHandler.count(slog.LevelWarn, "snell audit nft sync failed"); got != 1 {
		t.Fatalf("expected exactly 1 WARN across 6 identical audit nft failures, got %d", got)
	}
	if got := auditHandler.count(slog.LevelDebug, "snell audit nft sync failed"); got != 5 {
		t.Fatalf("expected 5 DEBUG retries across 6 failures, got %d", got)
	}

	failAudit.Store(false)
	ac.Sync(context.Background(), bindings)
	if got := auditHandler.count(slog.LevelInfo, "snell audit nft sync recovered"); got != 1 {
		t.Fatalf("expected 1 INFO recovery log for audit nft, got %d", got)
	}

	// 2. Manager 端口计数规则连续失败 6 次：只记 1 次 WARN，恢复后记 1 次 INFO
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "snell-server-v5")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	portHandler := &captureLogHandler{}
	runner := &toggleNFTRunner{avail: false}
	nm := nft.NewWithRunner(runner, slog.New(portHandler))
	mgr := NewManager(tmp, BinPaths{V5: fakeBin}, nm, stats.New(), slog.New(portHandler))
	mgr.SetNFTRecoverBackoff(10*time.Second, 10*time.Second)
	defer mgr.Close()

	spec := wire.InboundSpec{
		Tag:      "demo-snell-logdedup",
		Protocol: wire.ProtoSnell,
		Listen:   "127.0.0.1",
		Port:     39521,
		Settings: json.RawMessage(`{"version":5,"obfs":"off"}`),
		Users: []wire.UserCred{
			{ID: 78, Name: "demo-u78", PSK: "demo-psk-dedup-0123456789a", Port: 39521},
		},
	}
	_, _ = mgr.Apply(context.Background(), []wire.InboundSpec{spec})
	for i := 0; i < 5; i++ {
		_ = mgr.tryRecoverNFT(context.Background())
	}
	if got := portHandler.count(slog.LevelWarn, "snell nft port counters unavailable"); got != 1 {
		t.Fatalf("expected exactly 1 WARN across 6 identical port nft failures, got %d", got)
	}
	if got := portHandler.count(slog.LevelDebug, "snell nft port counters still unavailable"); got != 5 {
		t.Fatalf("expected 5 DEBUG retries across 6 port nft failures, got %d", got)
	}

	runner.setAvailable(true)
	if ok := mgr.tryRecoverNFT(context.Background()); !ok {
		t.Fatalf("expected tryRecoverNFT to succeed after nft became available")
	}
	if got := portHandler.count(slog.LevelInfo, "snell nftables port counters recovered automatically"); got != 1 {
		t.Fatalf("expected 1 INFO recovery log for port nft, got %d", got)
	}
}
