package forward

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func TestConnUISmallTransfer(t *testing.T) {
	ln, err := net.Listen("tcp4", net.JoinHostPort("localhost", "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	tr := tracker.New()
	m := NewManager(tr, nil)
	defer m.Close()
	port := pickFreeTCPPort(t)
	if errs := m.Apply(t.Context(), []wire.ForwardSpec{{ID: 7, Tag: "fwd-7", Port: port, Network: wire.ForwardNetTCP, Targets: []wire.ForwardTarget{{Addr: ln.Addr().String(), Weight: 1}}, Balance: wire.BalanceRoundRobin}}, wire.OutboundSpec{}); len(errs) > 0 {
		t.Fatal(errs)
	}
	c, err := net.Dial("tcp4", fmt.Sprintf("localhost:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	const size = 4096
	data := make([]byte, size)
	if _, err = c.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(c, data); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			var up, down uint64
			for range 20 {
				rows := tr.List(0)
				if len(rows) != 1 {
					t.Error("expected one connection")
					return
				}
				r := rows[0]
				if r.UpstreamLocal == "" || r.Up == 0 || r.Down == 0 || r.Up < up || r.Down < down {
					t.Errorf("invalid snapshot %d/%d", r.Up, r.Down)
					return
				}
				up, down = r.Up, r.Down
			}
		})
	}
	wg.Wait()
	for _, v := range m.SnapshotTraffic() {
		if v.Up != 0 || v.Down != 0 {
			t.Fatal("query changed billing")
		}
	}
	_ = c.Close()
	m.Close()
	var up, down uint64
	for _, v := range m.SnapshotTraffic() {
		up += v.Up
		down += v.Down
	}
	if up != size || down != size || len(tr.List(0)) != 0 {
		t.Fatalf("after close %d/%d", up, down)
	}
}
