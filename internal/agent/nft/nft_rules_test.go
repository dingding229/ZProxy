package nft

import (
	"context"
	"strings"
	"testing"
)

type captureRunner struct {
	scripts []string
}

func (c *captureRunner) Run(_ context.Context, stdin string, _ ...string) ([]byte, error) {
	c.scripts = append(c.scripts, stdin)
	return nil, nil
}

func TestEnsurePortRulesScript(t *testing.T) {
	cr := &captureRunner{}
	m := NewWithRunner(cr, nil)

	err := m.EnsurePortRules(context.Background(), []PortRule{
		{Port: 30001, RateUpBps: 1_000_000, RateDownBps: 2_000_000, MaxConns: 5},
		{Port: 30002},
	})
	if err != nil {
		t.Fatalf("EnsurePortRules: %v", err)
	}
	if len(cr.scripts) != 1 {
		t.Fatalf("expected 1 script, got %d", len(cr.scripts))
	}
	s := cr.scripts[0]
	wantSnippets := []string{
		`add counter inet zproxy snell_in_30001`,
		`add counter inet zproxy snell_out_30001`,
		`add rule inet zproxy snell_in meta l4proto { tcp, udp } th dport 30001 ct state new ct count over 5 drop`,
		`add rule inet zproxy snell_in meta l4proto { tcp, udp } th dport 30001 limit rate over 1000000 bytes/second burst 250000 bytes drop`,
		`add rule inet zproxy snell_out meta l4proto { tcp, udp } th sport 30001 limit rate over 2000000 bytes/second burst 500000 bytes drop`,
		`add rule inet zproxy snell_in tcp dport 30001 counter name "snell_in_30001"`,
		`add rule inet zproxy snell_out tcp sport 30001 counter name "snell_out_30001"`,
		`add counter inet zproxy snell_in_30002`,
	}
	for _, want := range wantSnippets {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q\nfull script:\n%s", want, s)
		}
	}
	// 30002 未设置限速/并发上限，不应生成 limit / ct count 规则
	if strings.Contains(s, "dport 30002 limit") || strings.Contains(s, "dport 30002 ct") {
		t.Errorf("unexpected limit rule for unthrottled port 30002:\n%s", s)
	}
}
