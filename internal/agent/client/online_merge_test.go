package client

import (
	"reflect"
	"testing"

	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func TestMergeOnlineUsersCrossProtocolAndIPNormalization(t *testing.T) {
	trackerUsers := []tracker.OnlineUser{
		{
			UserID: 1,
			Conns:  2,
			IPs:    []string{"::ffff:203.0.113.10", "2001:db8::1"},
		},
		{
			UserID: 2,
			Conns:  1,
			IPs:    []string{"198.51.100.2"},
		},
	}
	snellConns := []wire.ConnInfo{
		// Same user 1, same IPv4 (with port) -> Conns increments, IP deduplicated
		{ID: "snell-tcp-33000-203.0.113.10-50001", UserID: 1, Source: "203.0.113.10:50001"},
		// Same user 1, ShadowTLS Snell conn from IPv4-mapped IPv6 -> normalized & deduplicated
		{ID: "snell-stls-1", UserID: 1, Source: "[::ffff:203.0.113.10]:50002"},
		// Same user 1, new IP
		{ID: "snell-tcp-33000-203.0.113.20-50003", UserID: 1, Source: "203.0.113.20:50003"},
		// Snell-only user 3 (2 connections from same IP)
		{ID: "snell-tcp-33001-198.51.100.3-60001", UserID: 3, Source: "198.51.100.3:60001"},
		{ID: "snell-tcp-33001-198.51.100.3-60002", UserID: 3, Source: "198.51.100.3:60002"},
	}

	got := mergeOnlineUsers(trackerUsers, snellConns)
	want := []wire.OnlineUser{
		{
			UserID: 1,
			Conns:  5, // 2 tracker + 3 snell (including 1 shadowtls)
			IPs:    []string{"2001:db8::1", "203.0.113.10", "203.0.113.20"},
		},
		{
			UserID: 2,
			Conns:  1,
			IPs:    []string{"198.51.100.2"},
		},
		{
			UserID: 3,
			Conns:  2,
			IPs:    []string{"198.51.100.3"},
		},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeOnlineUsers mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	if empty := mergeOnlineUsers(nil, nil); empty != nil {
		t.Fatalf("expected nil for empty inputs, got %+v", empty)
	}
}
