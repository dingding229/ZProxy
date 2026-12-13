package hub

import (
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestQ1_M5_TrafficReportLimitsAndClampReportTime(t *testing.T) {
	if isOversizedTrafficReport(wire.TrafficReport{
		Items:     make([]wire.TrafficItem, MaxTrafficItems),
		Forwards:  make([]wire.ForwardTraffic, MaxTrafficForwards),
		Outbounds: make([]wire.OutboundTraffic, MaxTrafficOutbounds),
		RuleHits:  make([]wire.RuleHit, MaxTrafficRuleHits),
	}) {
		t.Fatalf("at-limit report should not exceed limits")
	}
	if !isOversizedTrafficReport(wire.TrafficReport{
		Items: make([]wire.TrafficItem, MaxTrafficItems+1),
	}) {
		t.Fatalf("over-limit items must trigger exceeds limits")
	}
	if !isOversizedTrafficReport(wire.TrafficReport{
		Forwards: make([]wire.ForwardTraffic, MaxTrafficForwards+1),
	}) {
		t.Fatalf("over-limit forwards must trigger exceeds limits")
	}
	if !isOversizedTrafficReport(wire.TrafficReport{
		Outbounds: make([]wire.OutboundTraffic, MaxTrafficOutbounds+1),
	}) {
		t.Fatalf("over-limit outbounds must trigger exceeds limits")
	}
	if !isOversizedTrafficReport(wire.TrafficReport{
		RuleHits: make([]wire.RuleHit, MaxTrafficRuleHits+1),
	}) {
		t.Fatalf("over-limit rule hits must trigger exceeds limits")
	}

	now := time.Unix(1_750_000_000, 0).Unix()

	// Valid within [now-7d, now+5m]
	if got, clamped := clampReportTime(now-3600, now); clamped || got != now-3600 {
		t.Fatalf("valid past time should not clamp: got=%d clamped=%v", got, clamped)
	}
	if got, clamped := clampReportTime(now+120, now); clamped || got != now+120 {
		t.Fatalf("valid slight future time should not clamp: got=%d clamped=%v", got, clamped)
	}

	// Out of bounds -> clamped to now
	if got, clamped := clampReportTime(now-int64((8*24*time.Hour).Seconds()), now); !clamped || got != now {
		t.Fatalf("too old time should clamp to now: got=%d clamped=%v", got, clamped)
	}
	if got, clamped := clampReportTime(now+int64((10*time.Minute).Seconds()), now); !clamped || got != now {
		t.Fatalf("too future time should clamp to now: got=%d clamped=%v", got, clamped)
	}
	if got, clamped := clampReportTime(0, now); !clamped || got != now {
		t.Fatalf("zero time should clamp to now: got=%d clamped=%v", got, clamped)
	}
}
