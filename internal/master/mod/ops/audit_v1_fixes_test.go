package ops_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	. "zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

// M10: 告警规则缓存回填前复核版本号，并发 UpdateRule 失效后旧快照不得覆盖新规则。
func TestM10RuleCacheGenerationPreventsStaleBackfill(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	svc := alerts.NewService(st, t.TempDir(), nil)
	defer svc.Stop()

	// 初始化规则 cooldown = 10
	cd10 := 10
	if _, err := svc.UpdateRule(ctx, EventNodeOffline, RuleUpdateInput{CooldownMinutes: &cd10}); err != nil {
		t.Fatal(err)
	}
	svc.InvalidateRuleCache()

	entered := make(chan struct{})
	release := make(chan struct{})
	svc.SetRuleLoadHookForTest(func() {
		close(entered)
		<-release
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = svc.GetRule(ctx, EventNodeOffline)
	}()

	<-entered
	// 并发更新规则 cooldown = 45（内部会 InvalidateRuleCache 并递增 ruleGen）
	svc.SetRuleLoadHookForTest(nil)
	cd45 := 45
	if _, err := svc.UpdateRule(ctx, EventNodeOffline, RuleUpdateInput{CooldownMinutes: &cd45}); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done

	got, err := svc.GetRule(ctx, EventNodeOffline)
	if err != nil {
		t.Fatal(err)
	}
	if got.CooldownMinutes != 45 {
		t.Fatalf("expected cooldown=45 after concurrent update, got %d (stale cache backfill!)", got.CooldownMinutes)
	}
}

func TestBM08_StopCancelsMonitorsWithoutOuterCtxCancel(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "alerts-bm08.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	svc := alerts.NewService(st, t.TempDir(), nil)
	// 传入不可取消的外层 ctx，单独调用 Stop() 也必须立即退出监控协程而不永久阻塞
	svc.Start(context.Background())

	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Stop()
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Service.Stop() hung when outer Start(ctx) was not cancelled")
	}
}
