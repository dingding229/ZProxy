package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/tracker"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

// Each child inherits a private socket, not a pathname. EOF invalidates the
// snapshot even if the PID is reused. No polling of disk, trust in files, or
// collision with the new tracker's c-1, c-2, ... namespace.
const drainFDEnv = "ZPROXY_DRAIN_FD"
const drainFreshness = 6 * time.Second

type drainIdentity struct {
	PID        int
	Generation string
}

func (id drainIdentity) prefix() string {
	digest := sha256.Sum256([]byte(id.Generation))
	return fmt.Sprintf("drain-%x-", digest[:16])
}

type drainSnapshot struct {
	Owner drainIdentity
	At    time.Time
	Rows  []wire.ConnInfo
}

type drainCommand struct {
	Owner drainIdentity
	Kill  wire.ConnKill
}

type drainReader struct {
	owner    drainIdentity
	mu       sync.RWMutex
	snapshot drainSnapshot
	commands chan wire.ConnKill
	done     chan struct{}
}

func inheritedDrain(log *slog.Logger) *drainReader {
	raw := os.Getenv(drainFDEnv)
	if !IsUpgradeChild() || raw == "" || UpgradeChildGeneration() == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 4 {
		return nil
	}
	f := os.NewFile(uintptr(fd), "drain-child")
	if f == nil {
		return nil
	}
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		log.Warn("upgrade: open drain socket failed", "err", err)
		return nil
	}
	return readDrain(c, drainIdentity{os.Getppid(), UpgradeChildGeneration()}, log)
}

func readDrain(c net.Conn, owner drainIdentity, log *slog.Logger) *drainReader {
	d := &drainReader{owner: owner, commands: make(chan wire.ConnKill, 16), done: make(chan struct{})}
	go func() {
		defer safego.Recover(log, "drain.snapshot")
		defer c.Close()
		defer func() {
			d.mu.Lock()
			d.snapshot = drainSnapshot{}
			close(d.done)
			d.mu.Unlock()
		}()
		dec := json.NewDecoder(c)
		for {
			var snap drainSnapshot
			if err := dec.Decode(&snap); err != nil {
				if err != io.EOF {
					log.Debug("upgrade: drain reader closed", "err", err)
				}
				return
			}
			if snap.Owner != owner {
				log.Warn("upgrade: invalid drain owner")
				return
			}
			d.mu.Lock()
			d.snapshot = snap
			d.mu.Unlock()
		}
	}()
	go func() {
		defer safego.Recover(log, "drain.kill")
		enc := json.NewEncoder(c)
		for {
			select {
			case <-d.done:
				return
			case req := <-d.commands:
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				if err := enc.Encode(drainCommand{owner, req}); err != nil {
					log.Warn("upgrade: send drain kill failed", "err", err)
					_ = c.Close()
					return
				}
			}
		}
	}()
	return d
}

func (u *Upgrader) DrainingConns(userID int64) []wire.ConnInfo {
	if u == nil || u.drain == nil {
		return nil
	}
	d := u.drain
	select {
	case <-d.done:
		return nil
	default:
	}
	d.mu.RLock()
	snap := d.snapshot
	d.mu.RUnlock()
	age := time.Since(snap.At)
	if snap.Owner != d.owner || age < 0 || age > drainFreshness {
		return nil
	}
	prefix := d.owner.prefix()
	var rows []wire.ConnInfo
	for _, row := range snap.Rows {
		if userID == 0 || row.UserID == userID {
			row.ID = prefix + row.ID
			rows = append(rows, row)
		}
	}
	return rows
}

func (u *Upgrader) KillDraining(req wire.ConnKill) {
	if u == nil || u.drain == nil {
		return
	}
	d := u.drain
	prefix := d.owner.prefix()
	cmd := wire.ConnKill{UserID: req.UserID}
	for _, id := range req.IDs {
		if raw, ok := strings.CutPrefix(id, prefix); ok && strings.HasPrefix(raw, "c-") {
			cmd.IDs = append(cmd.IDs, raw)
		}
	}
	if len(cmd.IDs) == 0 && cmd.UserID <= 0 {
		return
	}
	select {
	case <-d.done:
		return
	case d.commands <- cmd:
	default:
		u.cfg.Log.Warn("upgrade: drain kill queue full")
	}
}

// Only the old tracker is sampled. Snell sockets are adopted and already
// visible in the child. Neither goroutine owns or delays the drain loop.
func serveDrain(ctx context.Context, c net.Conn, owner drainIdentity, tr *tracker.Tracker, log *slog.Logger) {
	go func() {
		defer safego.Recover(log, "drain.commands")
		defer c.Close()
		dec := json.NewDecoder(c)
		for {
			var cmd drainCommand
			if err := dec.Decode(&cmd); err != nil {
				return
			}
			if cmd.Owner != owner {
				return
			}
			if len(cmd.Kill.IDs) > 0 {
				tr.Kill(cmd.Kill.IDs...)
			}
			if cmd.Kill.UserID > 0 {
				tr.KillUser(cmd.Kill.UserID)
			}
		}
	}()
	go func() {
		defer safego.Recover(log, "drain.publish")
		defer c.Close()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		enc := json.NewEncoder(c)
		for {
			snap := drainSnapshot{Owner: owner, At: time.Now()}
			for _, r := range tr.List(0) {
				if r.Network != "tcp" {
					continue
				}
				snap.Rows = append(snap.Rows, wire.ConnInfo{ID: r.ID, UserID: r.UserID, InboundTag: r.InboundTag, Network: r.Network, Source: r.Source, Destination: r.Destination, Start: r.Start, Up: r.Up, Down: r.Down, UpstreamLocal: r.UpstreamLocal})
			}
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if err := enc.Encode(snap); err != nil {
				log.Debug("upgrade: drain stream closed", "err", err)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
