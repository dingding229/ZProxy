package client

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestR5_14_PolicyQueueOutOfOrderSnapshotDoesNotOverwriteNewer 验证 R5-14：
// worker 阻塞期间逆序入队（高版本 10 先入队、旧版本 5/8/0 后入队）不得覆盖已排队的高版本快照；
// 高版本执行后再次到达的旧版本 9 同样被拒绝，新版本 11 正常执行；不同策略类别之间代次互不干扰。
func TestR5_14_PolicyQueueOutOfOrderSnapshotDoesNotOverwriteNewer(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	q := newPolicyQueue(log, 64, nil)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		q.run(sessCtx)
	}()

	block := make(chan struct{})
	entered := make(chan struct{})
	q.EnqueueEvent(func() {
		close(entered)
		<-block
	})
	<-entered

	var mu sync.Mutex
	var executed []int64
	record := func(rev int64) func() {
		return func() {
			mu.Lock()
			executed = append(executed, rev)
			mu.Unlock()
		}
	}

	if !q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 10, record(10)) {
		t.Fatalf("rev=10 should be accepted")
	}
	if q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 5, record(5)) {
		t.Fatalf("R5-14: stale rev=5 must not overwrite queued rev=10")
	}
	if q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 8, record(8)) {
		t.Fatalf("R5-14: stale rev=8 must not overwrite queued rev=10")
	}
	if q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 0, record(0)) {
		t.Fatalf("R5-14: unversioned rev=0 must not overwrite versioned rev=10")
	}

	// 不同策略类别独立比较代次：IPBlock rev=3 不受 OnlineIPPolicy rev=10 影响
	var ipBlockRan int64
	ipBlockDone := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotIPBlock, 3, func() {
		ipBlockRan = 3
		close(ipBlockDone)
	}) {
		t.Fatalf("different kind rev=3 should be accepted independently")
	}

	close(block)

	select {
	case <-ipBlockDone:
	case <-time.After(2 * time.Second):
		cancel()
		wg.Wait()
		t.Fatalf("timeout waiting for ipBlock rev=3")
	}
	if ipBlockRan != 3 {
		t.Fatalf("expected ipBlock rev=3, got %d", ipBlockRan)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(executed)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 已执行 rev=10 后，迟到的旧版本 9 仍应被拒绝，更高版本 11 应正常执行
	if q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 9, record(9)) {
		t.Fatalf("R5-14: stale rev=9 after rev=10 must be rejected")
	}
	done11 := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 11, func() {
		record(11)()
		close(done11)
	}) {
		t.Fatalf("rev=11 should be accepted")
	}

	select {
	case <-done11:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for rev=11")
	}

	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(executed) != 2 || executed[0] != 10 || executed[1] != 11 {
		t.Fatalf("R5-14: executed revisions = %v, want [10 11]", executed)
	}
}

// TestR5_14_PolicyQueueAlternatingSnapshotsAndEvents 验证 R5-14：
// 快照（含逆序版本）与事件同时入队时交替消费不饿死，事件严格 FIFO，每类快照只执行最高代次。
func TestR5_14_PolicyQueueAlternatingSnapshotsAndEvents(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	q := newPolicyQueue(log, 64, nil)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		q.run(sessCtx)
	}()

	block := make(chan struct{})
	entered := make(chan struct{})
	q.EnqueueEvent(func() {
		close(entered)
		<-block
	})
	<-entered

	var mu sync.Mutex
	var trace []string
	var evOrder []int
	allDone := make(chan struct{})
	const expectedTotal = 6 // 3 distinct snapshot kinds + 3 events

	addTrace := func(s string) {
		mu.Lock()
		trace = append(trace, s)
		done := len(trace) == expectedTotal
		mu.Unlock()
		if done {
			close(allDone)
		}
	}

	// 3 类具备单调代次保证的快照，每类混入逆序版本
	q.EnqueueSnapshotWithRev(policySnapshotIPList, 7, func() { addTrace("snap:iplist:7") })
	q.EnqueueSnapshotWithRev(policySnapshotIPList, 3, func() { addTrace("snap:iplist:3") })
	q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 4, func() { addTrace("snap:online:4") })
	q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 9, func() { addTrace("snap:online:9") })
	q.EnqueueSnapshotWithRev(policySnapshotOnlineIPPolicy, 6, func() { addTrace("snap:online:6") })
	q.EnqueueSnapshotWithRev(policySnapshotIPBlock, 5, func() { addTrace("snap:ipblock:5") })
	q.EnqueueSnapshotWithRev(policySnapshotIPBlock, 2, func() { addTrace("snap:ipblock:2") })

	// 3 条 FIFO 事件
	for i := 1; i <= 3; i++ {
		idx := i
		q.EnqueueEvent(func() {
			mu.Lock()
			evOrder = append(evOrder, idx)
			mu.Unlock()
			addTrace("ev")
		})
	}

	close(block)
	select {
	case <-allDone:
	case <-time.After(2 * time.Second):
		cancel()
		wg.Wait()
		t.Fatalf("timeout waiting for alternating snapshot/event execution")
	}
	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(evOrder) != 3 || evOrder[0] != 1 || evOrder[1] != 2 || evOrder[2] != 3 {
		t.Fatalf("events out of FIFO order: %v", evOrder)
	}
	joined := strings.Join(trace, ",")
	for _, want := range []string{"snap:iplist:7", "snap:online:9", "snap:ipblock:5"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected highest-rev snapshot %s in trace: %v", want, trace)
		}
	}
	for _, stale := range []string{"snap:iplist:3", "snap:online:4", "snap:online:6", "snap:ipblock:2"} {
		if strings.Contains(joined, stale) {
			t.Fatalf("stale snapshot %s executed in trace: %v", stale, trace)
		}
	}
	// 验证快照与事件交替消费（避免其中一侧被完全饿死）
	if trace[0] == "ev" && trace[1] == "ev" && trace[2] == "ev" {
		t.Fatalf("expected alternating consumption, got trace: %v", trace)
	}
}

// TestR5_14_AccessRulesLatestWinsWhenRevisionDecreases 验证非单调代次类别不会因版本号下降而被误丢：
//   - AccessRulesApply.Revision 来自规则集 MAX(updated_at)，删除最新规则（200 -> 100）或删光规则（-> 0）时，
//     无论是在队列中合并还是前一条已执行后到达，新快照都必须被执行（latest-wins）。
//   - PortGuardApply 在同会话收到 PortGuardStateOff 时会重发更小的 ConfirmedRevision（6 -> 5），同样必须被执行。
func TestR5_14_AccessRulesLatestWinsWhenRevisionDecreases(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	q := newPolicyQueue(log, 64, nil)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		q.run(sessCtx)
	}()

	var mu sync.Mutex
	var accessRevs []int64
	recordAccess := func(rev int64, done chan struct{}) func() {
		return func() {
			mu.Lock()
			accessRevs = append(accessRevs, rev)
			mu.Unlock()
			if done != nil {
				close(done)
			}
		}
	}

	// 场景 1：先执行 rev=200，随后删除最新规则下发 rev=100、删光规则下发 rev=0，均必须被执行。
	done200 := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotAccessRules, 200, recordAccess(200, done200)) {
		t.Fatalf("access_rules rev=200 should be accepted")
	}
	select {
	case <-done200:
	case <-time.After(2 * time.Second):
		cancel()
		wg.Wait()
		t.Fatalf("timeout waiting for access_rules rev=200")
	}

	done100 := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotAccessRules, 100, recordAccess(100, done100)) {
		t.Fatalf("access_rules rev=100 after rev=200 must be accepted (latest-wins)")
	}
	select {
	case <-done100:
	case <-time.After(2 * time.Second):
		cancel()
		wg.Wait()
		t.Fatalf("timeout waiting for access_rules rev=100")
	}

	done0 := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotAccessRules, 0, recordAccess(0, done0)) {
		t.Fatalf("access_rules rev=0 (all rules deleted) must be accepted (latest-wins)")
	}
	select {
	case <-done0:
	case <-time.After(2 * time.Second):
		cancel()
		wg.Wait()
		t.Fatalf("timeout waiting for access_rules rev=0")
	}

	// 场景 2：worker 阻塞期间先后入队 rev=200 与 rev=100，应按 latest-wins 覆盖并仅执行 rev=100；
	// 同理 PortGuard 先入队 rev=6 再入队已确认回退 rev=5，也应覆盖并执行 rev=5。
	block := make(chan struct{})
	entered := make(chan struct{})
	q.EnqueueEvent(func() {
		close(entered)
		<-block
	})
	<-entered

	doneMerged100 := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotAccessRules, 200, recordAccess(200, nil)) {
		t.Fatalf("queued access_rules rev=200 should be accepted")
	}
	if !q.EnqueueSnapshotWithRev(policySnapshotAccessRules, 100, recordAccess(100, doneMerged100)) {
		t.Fatalf("queued access_rules rev=100 should overwrite rev=200 (latest-wins)")
	}

	var pgRev int64
	donePG := make(chan struct{})
	if !q.EnqueueSnapshotWithRev(policySnapshotPortGuard, 6, func() { pgRev = 6 }) {
		t.Fatalf("queued port_guard rev=6 should be accepted")
	}
	if !q.EnqueueSnapshotWithRev(policySnapshotPortGuard, 5, func() {
		pgRev = 5
		close(donePG)
	}) {
		t.Fatalf("queued port_guard confirmed rollback rev=5 should overwrite rev=6 (latest-wins)")
	}

	close(block)

	for name, ch := range map[string]chan struct{}{
		"merged access_rules rev=100": doneMerged100,
		"port_guard rev=5":            donePG,
	} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			cancel()
			wg.Wait()
			t.Fatalf("timeout waiting for %s", name)
		}
	}

	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	want := []int64{200, 100, 0, 100}
	if len(accessRevs) != len(want) {
		t.Fatalf("access_rules executed revs = %v, want %v", accessRevs, want)
	}
	for i := range want {
		if accessRevs[i] != want[i] {
			t.Fatalf("access_rules executed revs = %v, want %v", accessRevs, want)
		}
	}
	if pgRev != 5 {
		t.Fatalf("port_guard executed rev = %d, want 5", pgRev)
	}
}
