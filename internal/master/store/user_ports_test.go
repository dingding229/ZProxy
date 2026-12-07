package store_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func openTestStoreA1(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "a1.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func mkUser(name string, enabled bool) store.User {
	return store.User{
		Name: name, Enabled: enabled,
		SubToken: "sub-" + name, UUID: "uuid-" + name, SSKey: "key-" + name,
		AnyTLSPass: "any-" + name, SocksUser: "su-" + name, SocksPass: "sp-" + name, SnellPSK: "psk-" + name,
	}
}

func TestUserPortsAllocationStabilityReclaimConflictAndExhausted(t *testing.T) {
	ctx := context.Background()
	st := openTestStoreA1(t)

	n1, err := st.CreateNode(ctx, "n1", "1.1.1.1", "tok1")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	u1, _ := st.CreateUser(ctx, mkUser("u1", true))
	u2, _ := st.CreateUser(ctx, mkUser("u2", true))

	// 1. 创建 3 个端口范围的 chacha20 入站（20001-20003），自动分配给 u1, u2
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:       n1.ID,
		Tag:          "ss-chacha",
		Protocol:     wire.ProtoSS2022,
		Listen:       "::",
		Port:         0,
		SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":20001,"port_range_end":20003}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create chacha inbound: %v", err)
	}
	if len(inb.UserPorts) != 2 || inb.UserPorts[0].UserID != u1.ID || inb.UserPorts[0].Port != 20001 || inb.UserPorts[1].UserID != u2.ID || inb.UserPorts[1].Port != 20002 {
		t.Fatalf("unexpected initial user_ports: %+v", inb.UserPorts)
	}

	// 2. 新建 u3 -> 分配 20003，u1/u2 端口保持不变
	u3, err := st.CreateUser(ctx, mkUser("u3", true))
	if err != nil {
		t.Fatalf("create u3: %v", err)
	}
	inb, _ = st.GetInbound(ctx, inb.ID)
	if len(inb.UserPorts) != 3 || inb.UserPorts[2].UserID != u3.ID || inb.UserPorts[2].Port != 20003 {
		t.Fatalf("unexpected user_ports after u3: %+v", inb.UserPorts)
	}

	// 3. 范围已满（3/3），新建 u4 返回 ErrPortRangeExhausted 且事务回滚（u4 未落库）
	if _, err := st.CreateUser(ctx, mkUser("u4", true)); !errors.Is(err, store.ErrPortRangeExhausted) {
		t.Fatalf("expected ErrPortRangeExhausted on u4, got %v", err)
	}
	users, _ := st.ListUsers(ctx)
	if len(users) != 3 {
		t.Fatalf("expected u4 rolled back, got %d users", len(users))
	}

	// 4. 停用 u2 -> 回收 20002，u1(20001) 与 u3(20003) 端口稳定不变
	if _, err := st.UpdateUser(ctx, u2.ID, u2.Name, "", false); err != nil {
		t.Fatalf("disable u2: %v", err)
	}
	inb, _ = st.GetInbound(ctx, inb.ID)
	if len(inb.UserPorts) != 2 || inb.UserPorts[0].Port != 20001 || inb.UserPorts[1].Port != 20003 {
		t.Fatalf("expected u1=20001 u3=20003 after disabling u2, got %+v", inb.UserPorts)
	}

	// 5. 新建 u4 -> 复用被回收的 20002；再重新启用 u2 -> 范围耗尽返回 ErrPortRangeExhausted
	u4, err := st.CreateUser(ctx, mkUser("u4", true))
	if err != nil {
		t.Fatalf("create u4 after reclaim: %v", err)
	}
	inb, _ = st.GetInbound(ctx, inb.ID)
	portOf := func(uid int64) int {
		for _, up := range inb.UserPorts {
			if up.UserID == uid {
				return up.Port
			}
		}
		return 0
	}
	if portOf(u1.ID) != 20001 || portOf(u4.ID) != 20002 || portOf(u3.ID) != 20003 {
		t.Fatalf("unexpected ports after u4: %+v", inb.UserPorts)
	}
	if _, err := st.UpdateUser(ctx, u2.ID, u2.Name, "", true); !errors.Is(err, store.ErrPortRangeExhausted) {
		t.Fatalf("expected ErrPortRangeExhausted re-enabling u2, got %v", err)
	}

	// 6. 删除 u3 -> 级联回收 20003
	if err := st.DeleteUser(ctx, u3.ID); err != nil {
		t.Fatalf("delete u3: %v", err)
	}
	inb, _ = st.GetInbound(ctx, inb.ID)
	if len(inb.UserPorts) != 2 || portOf(u1.ID) != 20001 || portOf(u4.ID) != 20002 {
		t.Fatalf("unexpected ports after deleting u3: %+v", inb.UserPorts)
	}

	// 7. 端口范围冲突：同节点创建落在 20001-20003 内的单端口入站或重叠范围入站均返回 ErrPortConflict
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: n1.ID, Tag: "s5-conflict", Protocol: wire.ProtoSocks5, Listen: "::", Port: 20002,
		SettingsJSON: `{"udp":true}`, AllUsers: true, Enabled: true,
	}, nil); !errors.Is(err, store.ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for single port in range, got %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: n1.ID, Tag: "ss-overlap", Protocol: wire.ProtoSS2022, Listen: "::", Port: 0,
		SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":20003,"port_range_end":20010}`,
		AllUsers:     true, Enabled: true,
	}, nil); !errors.Is(err, store.ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for overlapping range, got %v", err)
	}

	// 8. 并发调用 SyncInboundUserPorts 通过 -race
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := st.SyncInboundUserPorts(ctx, inb.ID); err != nil {
				t.Errorf("concurrent sync %d failed: %v", idx, err)
			}
		}(g)
	}
	wg.Wait()

	// 9. ListUserPortsByNode 校验
	byNode, err := st.ListUserPortsByNode(ctx, n1.ID)
	if err != nil {
		t.Fatalf("ListUserPortsByNode: %v", err)
	}
	if byNode[inb.ID][u1.ID] != 20001 || byNode[inb.ID][u4.ID] != 20002 {
		t.Fatalf("unexpected ListUserPortsByNode: %+v", byNode)
	}
	_ = fmt.Sprintf
}
