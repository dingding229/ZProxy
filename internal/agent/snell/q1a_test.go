package snell

import (
	"context"
	"encoding/json"
	"testing"

	"zproxy/internal/wire"
)

func TestApplyRejectsInvalidTagPathTraversal(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{V5: "/bin/true", V6: "/bin/true"}, nil, nil, nil)
	defer mgr.Close()

	fatal, _ := mgr.Apply(context.Background(), []wire.InboundSpec{
		{
			Tag:      "../../etc",
			Protocol: wire.ProtoSnell,
			Listen:   "127.0.0.1",
			Settings: json.RawMessage(`{"version":6}`),
			Users: []wire.UserCred{
				{ID: 1, Port: 19999, PSK: "testpsk"},
			},
		},
	})
	if len(fatal) != 1 || fatal[0].Tag != "../../etc" {
		t.Fatalf("expected 1 fatal error for invalid tag, got %+v", fatal)
	}
}
