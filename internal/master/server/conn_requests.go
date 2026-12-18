package server

import (
	"context"
	"sync"
	"time"

	"zproxy/internal/wire"
)

// Only identical, unfiltered in-flight requests share an envelope. Each consumer
// decodes its own copy, applies its own deadline and filters independently.
type connRequestGroup struct {
	mu     sync.Mutex
	active map[int64]*connRequest
}
type connRequest struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	env     wire.Envelope
	err     error
}

func (g *connRequestGroup) request(ctx context.Context, id int64, run func(context.Context) (wire.Envelope, error)) (wire.Envelope, error) {
	if err := ctx.Err(); err != nil {
		return wire.Envelope{}, err
	}
	g.mu.Lock()
	if g.active == nil {
		g.active = make(map[int64]*connRequest)
	}
	call := g.active[id]
	if call == nil {
		rpc, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &connRequest{done: make(chan struct{}), cancel: cancel}
		g.active[id] = call
		go func() {
			defer cancel()
			call.env, call.err = run(rpc)
			g.mu.Lock()
			if g.active[id] == call {
				delete(g.active, id)
			}
			close(call.done)
			g.mu.Unlock()
		}()
	}
	call.waiters++
	g.mu.Unlock()
	select {
	case <-call.done:
		return call.env, call.err
	case <-ctx.Done():
		g.mu.Lock()
		call.waiters--
		if call.waiters == 0 && g.active[id] == call {
			delete(g.active, id)
			call.cancel()
		}
		g.mu.Unlock()
		return wire.Envelope{}, ctx.Err()
	}
}

func (s *Server) requestConns(ctx context.Context, id int64) (wire.Envelope, error) {
	return s.connRequests.request(ctx, id, func(shared context.Context) (wire.Envelope, error) {
		// Bound even a continuous stream of overlapping callers.
		per, _ := s.connListTimeouts(false)
		rpc, cancel := context.WithTimeout(shared, per)
		defer cancel()
		return s.hub.Request(rpc, id, wire.TypeConnList, wire.ConnList{})
	})
}

func (s *Server) logConnFailure(ctx context.Context, id, user int64, name, reqID string, timeout time.Duration, aggregate bool, err error) {
	if name == "" {
		if node, e := s.store.GetNode(ctx, id); e == nil {
			name = node.Name
		} else {
			s.log.Debug("conn.list node name unavailable", "node_id", id, "err", e)
		}
	}
	s.log.Warn("conn.list rpc failed", "node_id", id, "node_name", name, "user_id", user, "request_id", reqID, "timeout_ms", timeout.Milliseconds(), "aggregate", aggregate, "err", err)
}
