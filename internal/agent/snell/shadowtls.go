package snell

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"

	singstls "github.com/sagernet/sing-shadowtls"

	"zproxy/internal/agent/shadowtls"
	"zproxy/internal/wire"
)

type snellSTLSServer struct {
	listen       string
	externalPort int
	internalPort int
	settings     wire.ShadowTLSSettings
	userName     string
	pass         string
	srv          *shadowtls.Server
}

type snellSTLSConn struct {
	id      string
	tag     string
	userID  int64
	source  string
	start   int64
	up      atomic.Uint64
	down    atomic.Uint64
	closeFn func()
}

func (m *Manager) makeShadowTLSOnConn(tag string, userID int64) shadowtls.OnConnFunc {
	return func(remote net.Addr, closeConn func()) (func(up, down uint64), func()) {
		seq := m.stlsConnSeq.Add(1)
		id := fmt.Sprintf("snell-stls-%d", seq)
		src := ""
		if remote != nil {
			src = remote.String()
		}
		c := &snellSTLSConn{
			id:      id,
			tag:     tag,
			userID:  userID,
			source:  src,
			start:   m.now().Unix(),
			closeFn: closeConn,
		}
		m.connMu.Lock()
		if m.stlsConns == nil {
			m.stlsConns = make(map[string]*snellSTLSConn)
		}
		m.stlsConns[id] = c
		m.connMu.Unlock()

		onBytes := func(up, down uint64) {
			if up > 0 {
				c.up.Add(up)
				if m.stats != nil {
					m.stats.AddUp(userID, tag, up)
				}
			}
			if down > 0 {
				c.down.Add(down)
				if m.stats != nil {
					m.stats.AddDown(userID, tag, down)
				}
			}
		}
		onClose := func() {
			m.connMu.Lock()
			delete(m.stlsConns, id)
			m.connMu.Unlock()
		}
		return onBytes, onClose
	}
}

func (m *Manager) syncShadowTLSServers(ctx context.Context, desired map[procKey]desiredProc) []wire.InboundError {
	var toClose []*snellSTLSServer
	var toStart []desiredProc
	var errs []wire.InboundError

	m.mu.Lock()
	if m.stlsServers == nil {
		m.stlsServers = make(map[procKey]*snellSTLSServer)
	}
	for k, cur := range m.stlsServers {
		want, ok := desired[k]
		if !ok || want.shadowTLS == nil {
			toClose = append(toClose, cur)
			delete(m.stlsServers, k)
			continue
		}
		if cur.listen != want.shadowTLSListen ||
			cur.externalPort != want.port ||
			cur.internalPort != want.internalPort ||
			cur.settings != *want.shadowTLS {
			toClose = append(toClose, cur)
			delete(m.stlsServers, k)
			toStart = append(toStart, want)
			continue
		}
		if cur.pass != want.shadowTLSPass || cur.userName != want.shadowTLSUser {
			if uerr := cur.srv.UpdateUsers([]singstls.User{{
				Name:     want.shadowTLSUser,
				Password: want.shadowTLSPass,
			}}); uerr != nil {
				m.log.Warn("snell shadowtls update users failed",
					"inbound", k.tag, "user_id", k.userID, "err", uerr)
				errs = append(errs, wire.InboundError{
					Tag:   k.tag,
					Error: fmt.Sprintf("snell shadowtls update users for user %d: %v", k.userID, uerr),
				})
			} else {
				cur.pass = want.shadowTLSPass
				cur.userName = want.shadowTLSUser
			}
		}
	}
	for k, want := range desired {
		if want.shadowTLS == nil {
			continue
		}
		if _, exists := m.stlsServers[k]; !exists {
			already := false
			for _, q := range toStart {
				if q.key == k {
					already = true
					break
				}
			}
			if !already {
				toStart = append(toStart, want)
			}
		}
	}
	m.mu.Unlock()

	for _, s := range toClose {
		_ = s.srv.Close()
	}

	for _, dp := range toStart {
		srv, err := shadowtls.New(shadowtls.Config{
			Tag:            fmt.Sprintf("%s:u%d", dp.key.tag, dp.key.userID),
			Listen:         dp.shadowTLSListen,
			Port:           dp.port,
			Settings:       *dp.shadowTLS,
			TargetAddr:     net.JoinHostPort("127.0.0.1", strconv.Itoa(dp.internalPort)),
			SendProxyProto: false,
			Users: []singstls.User{{
				Name:     dp.shadowTLSUser,
				Password: dp.shadowTLSPass,
			}},
			Logger:    m.log,
			OnConn:    m.makeShadowTLSOnConn(dp.key.tag, dp.key.userID),
			IPBlocker: m.ipBlocker.Load(),
		})
		if err != nil {
			errs = append(errs, wire.InboundError{
				Tag:   dp.key.tag,
				Error: fmt.Sprintf("snell shadowtls init user %d: %v", dp.key.userID, err),
			})
			continue
		}
		if err := srv.Start(m.runCtx); err != nil {
			errs = append(errs, wire.InboundError{
				Tag:   dp.key.tag,
				Error: fmt.Sprintf("snell shadowtls listen user %d port %d: %v", dp.key.userID, dp.port, err),
			})
			continue
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			_ = srv.Close()
			continue
		}
		m.stlsServers[dp.key] = &snellSTLSServer{
			listen:       dp.shadowTLSListen,
			externalPort: dp.port,
			internalPort: dp.internalPort,
			settings:     *dp.shadowTLS,
			userName:     dp.shadowTLSUser,
			pass:         dp.shadowTLSPass,
			srv:          srv,
		}
		m.mu.Unlock()
	}
	_ = ctx
	return errs
}

func (m *Manager) closeAllShadowTLS() {
	m.mu.Lock()
	servers := make([]*snellSTLSServer, 0, len(m.stlsServers))
	for k, s := range m.stlsServers {
		servers = append(servers, s)
		delete(m.stlsServers, k)
	}
	m.mu.Unlock()

	for _, s := range servers {
		_ = s.srv.Close()
	}

	m.connMu.Lock()
	clear(m.stlsConns)
	m.connMu.Unlock()
}

func (m *Manager) listShadowTLSConnections(userID int64) []wire.ConnInfo {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	if len(m.stlsConns) == 0 {
		return nil
	}
	out := make([]wire.ConnInfo, 0, len(m.stlsConns))
	for _, c := range m.stlsConns {
		if userID > 0 && c.userID != userID {
			continue
		}
		out = append(out, wire.ConnInfo{
			ID:          c.id,
			UserID:      c.userID,
			InboundTag:  c.tag,
			Network:     "tcp",
			Source:      c.source,
			Destination: "",
			Start:       c.start,
			Up:          c.up.Load(),
			Down:        c.down.Load(),
		})
	}
	return out
}

func (m *Manager) killShadowTLSConnections(ids []string) {
	var closers []func()
	m.connMu.Lock()
	for _, id := range ids {
		if !strings.HasPrefix(id, "snell-stls-") {
			continue
		}
		if c, ok := m.stlsConns[id]; ok {
			closers = append(closers, c.closeFn)
		}
	}
	m.connMu.Unlock()
	for _, fn := range closers {
		if fn != nil {
			fn()
		}
	}
}

func (m *Manager) killShadowTLSUser(userID int64) {
	var closers []func()
	m.connMu.Lock()
	for _, c := range m.stlsConns {
		if c.userID == userID && c.closeFn != nil {
			closers = append(closers, c.closeFn)
		}
	}
	m.connMu.Unlock()
	for _, fn := range closers {
		fn()
	}
}
