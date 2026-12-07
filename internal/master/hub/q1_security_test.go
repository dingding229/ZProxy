package hub

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestQ1_M5_TruncateAndClampReportTime(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	items := make([]wire.TrafficItem, MaxTrafficItems+50)
	fwds := make([]wire.ForwardTraffic, MaxTrafficForwards+10)
	evs := make([]wire.ConnEvent, MaxConnEvents+25)
	obs := make([]wire.OutboundTraffic, MaxTrafficOutbounds+7)
	hits := make([]wire.RuleHit, MaxTrafficRuleHits+3)

	gi, gf, ge, go_, gh := truncateTrafficReport(log, 1, 1, items, fwds, evs, obs, hits)
	if len(gi) != MaxTrafficItems || len(gf) != MaxTrafficForwards || len(ge) != MaxConnEvents ||
		len(go_) != MaxTrafficOutbounds || len(gh) != MaxTrafficRuleHits {
		t.Fatalf("unexpected truncated lengths: items=%d fwds=%d evs=%d obs=%d hits=%d",
			len(gi), len(gf), len(ge), len(go_), len(gh))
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
