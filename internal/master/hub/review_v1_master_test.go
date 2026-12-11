package hub

import (
	"io"
	"log/slog"
	"testing"
)

func TestKickAllResetsLastActiveTouch(t *testing.T) {
	h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer h.Close()

	due1 := h.filterUsersForLastActiveTouch([]int64{42}, 1_700_000_000)
	if len(due1) != 1 || due1[0] != 42 {
		t.Fatalf("first touch: got %v, want [42]", due1)
	}
	// 60 秒内再次上报应被节流
	if due2 := h.filterUsersForLastActiveTouch([]int64{42}, 1_700_000_010); len(due2) != 0 {
		t.Fatalf("throttled touch: got %v, want []", due2)
	}

	// KickAll 必须自动清空 lastActiveTouch，恢复后立即可重新记录
	h.KickAll()
	due3 := h.filterUsersForLastActiveTouch([]int64{42}, 1_700_000_015)
	if len(due3) != 1 || due3[0] != 42 {
		t.Fatalf("after KickAll: got %v, want [42]", due3)
	}
}
