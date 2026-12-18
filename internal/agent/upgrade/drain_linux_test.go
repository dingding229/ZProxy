package upgrade

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func TestDrainSnapshotValidation(t *testing.T) {
	owner := drainIdentity{os.Getpid(), "demo"}
	for _, tc := range []struct {
		name       string
		pid        int
		generation string
		age        time.Duration
		want       int
	}{
		{"fresh", owner.PID, "demo", 0, 1}, {"expired", owner.PID, "demo", time.Minute, 0}, {"wrong pid", owner.PID + 1, "demo", 0, 0}, {"different upgrade", owner.PID, "other", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, child := net.Pipe()
			defer parent.Close()
			d := readDrain(child, owner, slog.Default())
			u := &Upgrader{drain: d}
			snap := drainSnapshot{Owner: drainIdentity{tc.pid, tc.generation}, At: time.Now().Add(-tc.age), Rows: []wire.ConnInfo{{ID: "c-1", UserID: 7}}}
			if err := json.NewEncoder(parent).Encode(snap); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(time.Second)
			for {
				d.mu.RLock()
				seen := !d.snapshot.At.IsZero()
				d.mu.RUnlock()
				select {
				case <-d.done:
					seen = true
				default:
				}
				if seen {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no snapshot")
				}
				time.Sleep(time.Millisecond)
			}
			if len(u.DrainingConns(7)) != tc.want || len(u.DrainingConns(8)) != 0 {
				t.Fatal("unexpected draining rows")
			}
			_ = parent.Close()
			select {
			case <-d.done:
			case <-time.After(time.Second):
				t.Fatal("reader did not exit")
			}
			if len(u.DrainingConns(0)) != 0 {
				t.Fatal("stale after EOF")
			}
		})
	}
}

func TestDrainSocketKill(t *testing.T) {
	parent, file, err := drainPair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	child, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	owner := drainIdentity{os.Getpid(), "demo"}
	log := slog.Default()
	u := &Upgrader{cfg: Config{Log: log}, drain: readDrain(child, owner, log)}
	tr := tracker.New()
	closed := make(chan struct{})
	entry := tr.Register(core.Metadata{Inbound: "fwd-7", Network: "tcp"}, func() error { close(closed); return nil })
	serveDrain(ctx, parent, owner, tr, log)
	deadline := time.Now().Add(3 * time.Second)
	for len(u.DrainingConns(0)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no draining rows")
		}
		time.Sleep(time.Millisecond)
	}
	row := u.DrainingConns(0)[0]
	if row.ID == entry.ID || row.InboundTag != "fwd-7" {
		t.Fatal("missing generation namespace")
	}
	u.KillDraining(wire.ConnKill{IDs: []string{entry.ID}})
	u.KillDraining(wire.ConnKill{IDs: []string{row.ID}})
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("parent did not receive kill")
	}
}
