package manager_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	"zproxy/internal/agent/manager"
	_ "zproxy/internal/core/proto/all"
	"zproxy/internal/wire"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestManagerDiffAndAppliedPersistence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := manager.New(dir, log)
	defer mgr.Close()

	port1 := freePort(t)
	port2 := freePort(t)

	// 1. 初始下发：新增 socks-1
	res := mgr.Apply(ctx, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{
			{
				Tag:      "socks-1",
				Protocol: wire.ProtoSocks5,
				Listen:   "127.0.0.1",
				Port:     port1,
				Settings: json.RawMessage(`{"udp":false}`),
				Users:    []wire.UserCred{{ID: 1, Name: "u1", Username: "u1", Password: "p1"}},
			},
		},
	})
	if !res.OK || res.Revision != 1 {
		t.Fatalf("initial apply failed: %+v", res)
	}
	// 确认 applied.json 已落盘
	if _, err := os.Stat(filepath.Join(dir, "applied.json")); err != nil {
		t.Fatalf("applied.json missing: %v", err)
	}

	// 2. 仅用户变化：热更新，不重建端口
	res = mgr.Apply(ctx, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{
			{
				Tag:      "socks-1",
				Protocol: wire.ProtoSocks5,
				Listen:   "127.0.0.1",
				Port:     port1,
				Settings: json.RawMessage(`{"udp":false}`),
				Users:    []wire.UserCred{{ID: 2, Name: "u2", Username: "u2", Password: "p2"}},
			},
		},
	})
	if !res.OK || res.Revision != 2 {
		t.Fatalf("hot user update failed: %+v", res)
	}

	// 3. 修改端口（非用户字段变更 -> 重建）并增加一个非法协议（单入站失败不影响其他入站）
	res = mgr.Apply(ctx, wire.ConfigApply{
		Revision: 3,
		Inbounds: []wire.InboundSpec{
			{
				Tag:      "socks-1",
				Protocol: wire.ProtoSocks5,
				Listen:   "127.0.0.1",
				Port:     port2,
				Settings: json.RawMessage(`{"udp":true}`),
				Users:    []wire.UserCred{{ID: 2, Name: "u2", Username: "u2", Password: "p2"}},
			},
			{
				Tag:      "bad-proto",
				Protocol: "unknown_proto",
				Listen:   "127.0.0.1",
				Port:     freePort(t),
				Settings: json.RawMessage(`{}`),
			},
		},
	})
	if res.OK || len(res.Errors) != 1 || res.Errors[0].Tag != "bad-proto" {
		t.Fatalf("expected only bad-proto to fail, got %+v", res)
	}

	// 4. 删除全部入站
	res = mgr.Apply(ctx, wire.ConfigApply{Revision: 4})
	if !res.OK || res.Revision != 4 {
		t.Fatalf("remove all inbounds failed: %+v", res)
	}
}
