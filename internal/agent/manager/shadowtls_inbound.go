package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"

	singstls "github.com/sagernet/sing-shadowtls"

	"zproxy/internal/agent/shadowtls"
	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/wire"
)

type shadowTLSUserUpdater interface {
	UpdateShadowTLSUsers(creds []wire.UserCred) error
}

// extractShadowTLSSpec 检查非 Snell 入站（SS2022 / Shadowsocks）是否启用了 ShadowTLS v3 外层封装。
// 返回 (stlsSettings, isPerUserPortRange, enabled)。
func extractShadowTLSSpec(spec wire.InboundSpec) (wire.ShadowTLSSettings, bool, bool) {
	switch spec.Protocol {
	case wire.ProtoSS2022:
		var s wire.SS2022Settings
		if json.Unmarshal(spec.Settings, &s) == nil && s.ShadowTLS != nil && s.ShadowTLS.Enabled {
			return *s.ShadowTLS, s.Method == "2022-blake3-chacha20-poly1305", true
		}
	case wire.ProtoShadowsocks:
		var s wire.ShadowsocksSettings
		if json.Unmarshal(spec.Settings, &s) == nil && s.ShadowTLS != nil && s.ShadowTLS.Enabled {
			return *s.ShadowTLS, false, true
		}
	}
	return wire.ShadowTLSSettings{}, false, false
}

// shadowTLSSingleInbound 封装单端口多用户入站（SS2022 AES / Shadowsocks）：
// 对外端口由 shadowtls.Server 监听，鉴权通过后通过 PROXY protocol v2 转发到 127.0.0.1:<internalPort> 的内部入站。
type shadowTLSSingleInbound struct {
	tag   string
	inner core.Inbound
	stls  *shadowtls.Server
}

func startShadowTLSSingleInbound(ctx context.Context, spec wire.InboundSpec, stlsCfg wire.ShadowTLSSettings, env core.Env, fdStore fdpass.Provider) (core.Inbound, error) {
	internalPort, err := shadowtls.AllocLoopbackPort()
	if err != nil {
		return nil, err
	}
	innerCfg := core.InboundConfig{
		Tag:      spec.Tag,
		Protocol: spec.Protocol,
		Listen:   "127.0.0.1",
		Port:     internalPort,
		Settings: spec.Settings,
		Users:    toCoreUsers(spec.Users),
	}
	inner, err := core.NewInbound(innerCfg, env)
	if err != nil {
		return nil, err
	}
	if err := inner.Start(ctx); err != nil {
		return nil, fmt.Errorf("shadowtls inner start: %w", err)
	}

	stlsSrv, err := shadowtls.New(shadowtls.Config{
		Tag:            spec.Tag,
		Listen:         spec.Listen,
		Port:           spec.Port,
		Settings:       stlsCfg,
		TargetAddr:     net.JoinHostPort("127.0.0.1", strconv.Itoa(internalPort)),
		SendProxyProto: true,
		Users:          shadowtls.UsersFromWire(spec.Users),
		Logger:         env.Logger,
		IPBlocker:      ipblock.FromContext(ctx),
	})
	if err != nil {
		_ = inner.Close()
		return nil, err
	}
	_ = fdStore
	if err := stlsSrv.Start(ctx); err != nil {
		_ = inner.Close()
		return nil, err
	}
	return &shadowTLSSingleInbound{
		tag:   spec.Tag,
		inner: inner,
		stls:  stlsSrv,
	}, nil
}

func (w *shadowTLSSingleInbound) Tag() string                       { return w.tag }
func (w *shadowTLSSingleInbound) Start(context.Context) error       { return nil }
func (w *shadowTLSSingleInbound) UpdateUsers(users []core.User) error { return w.inner.UpdateUsers(users) }

func (w *shadowTLSSingleInbound) UpdateShadowTLSUsers(creds []wire.UserCred) error {
	if err := w.inner.UpdateUsers(toCoreUsers(creds)); err != nil {
		return err
	}
	return w.stls.UpdateUsers(shadowtls.UsersFromWire(creds))
}

func (w *shadowTLSSingleInbound) PrepareSwitchover() error {
	return w.StopAccepting()
}

func (w *shadowTLSSingleInbound) KillByIP(match func(netip.Addr) bool) {
	if w.stls != nil {
		w.stls.KillByIP(match)
	}
}

func (w *shadowTLSSingleInbound) StopAccepting() error {
	err1 := w.stls.StopAccepting()
	if stopper, ok := w.inner.(fdpass.AcceptStopper); ok {
		if err2 := stopper.StopAccepting(); err2 != nil && err1 == nil {
			err1 = err2
		}
	}
	return err1
}

func (w *shadowTLSSingleInbound) Close() error {
	err1 := w.stls.Close()
	err2 := w.inner.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// ---------- 按用户端口范围入站（SS2022 chacha20） ----------

type perUserSTLS struct {
	externalPort int
	internalPort int
	pass         string
	srv          *shadowtls.Server
}

type shadowTLSPerUserInbound struct {
	tag     string
	listen  string
	stlsCfg wire.ShadowTLSSettings
	log     *slog.Logger
	inner   core.Inbound

	mu      sync.Mutex
	runCtx  context.Context
	cancel  context.CancelFunc
	entries map[int64]*perUserSTLS
}

func startShadowTLSPerUserInbound(ctx context.Context, spec wire.InboundSpec, stlsCfg wire.ShadowTLSSettings, env core.Env) (core.Inbound, error) {
	runCtx, cancel := context.WithCancel(ctx)
	w := &shadowTLSPerUserInbound{
		tag:     spec.Tag,
		listen:  spec.Listen,
		stlsCfg: stlsCfg,
		log:     env.Logger,
		runCtx:  runCtx,
		cancel:  cancel,
		entries: make(map[int64]*perUserSTLS),
	}

	innerCfg := core.InboundConfig{
		Tag:      spec.Tag,
		Protocol: spec.Protocol,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: spec.Settings,
		Users:    nil,
	}
	inner, err := core.NewInbound(innerCfg, env)
	if err != nil {
		cancel()
		return nil, err
	}
	if err := inner.Start(runCtx); err != nil {
		cancel()
		return nil, fmt.Errorf("shadowtls per-user inner start: %w", err)
	}
	w.inner = inner

	if err := w.UpdateShadowTLSUsers(spec.Users); err != nil {
		_ = w.Close()
		return nil, err
	}
	return w, nil
}

func (w *shadowTLSPerUserInbound) Tag() string                     { return w.tag }
func (w *shadowTLSPerUserInbound) Start(context.Context) error     { return nil }
func (w *shadowTLSPerUserInbound) UpdateUsers([]core.User) error   { return nil }

func (w *shadowTLSPerUserInbound) UpdateShadowTLSUsers(creds []wire.UserCred) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	desired := make(map[int64]wire.UserCred, len(creds))
	for _, c := range creds {
		if c.Port <= 0 || c.Key == "" || c.ShadowTLSPass == "" {
			continue
		}
		desired[c.ID] = c
	}

	// 1. 停止已删除或外部端口变更的用户监听
	for uid, cur := range w.entries {
		want, ok := desired[uid]
		if !ok || want.Port != cur.externalPort {
			_ = cur.srv.Close()
			delete(w.entries, uid)
		}
	}

	// 2. 为新用户分配内部回环端口，准备传给 inner ss2022 的用户表
	var firstErr error
	innerUsers := make([]core.User, 0, len(desired))
	var newlyCreated []int64
	for uid, want := range desired {
		cur, exists := w.entries[uid]
		if exists {
			if cur.pass != want.ShadowTLSPass {
				if err := cur.srv.UpdateUsers(singleSTLSUser(want)); err != nil {
					if firstErr == nil {
						firstErr = err
					}
					// FA-A-H05：外层密码热更新失败时，仍须保留该用户现有内部回环映射，避免被 inner.UpdateUsers 误拆。
				} else {
					cur.pass = want.ShadowTLSPass
				}
			}
			cu := toCoreUser(want)
			cu.Port = cur.internalPort
			innerUsers = append(innerUsers, cu)
			continue
		}

		internalPort, err := shadowtls.AllocLoopbackPort()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		w.entries[uid] = &perUserSTLS{
			externalPort: want.Port,
			internalPort: internalPort,
			pass:         want.ShadowTLSPass,
		}
		newlyCreated = append(newlyCreated, uid)
		cu := toCoreUser(want)
		cu.Port = internalPort
		innerUsers = append(innerUsers, cu)
	}

	// 3. 先更新内部 ss2022，使内部回环端口就绪；若失败则清理新分配条目并直接返回，避免启动悬空外层监听（FA-A-H05）。
	if err := w.inner.UpdateUsers(innerUsers); err != nil {
		for _, uid := range newlyCreated {
			delete(w.entries, uid)
		}
		if firstErr == nil {
			firstErr = err
		}
		return firstErr
	}

	// 4. 启动新用户的外部 ShadowTLS 监听
	failedNew := false
	for _, uid := range newlyCreated {
		entry := w.entries[uid]
		want := desired[uid]
		srv, err := shadowtls.New(shadowtls.Config{
			Tag:            fmt.Sprintf("%s:u%d", w.tag, uid),
			Listen:         w.listen,
			Port:           entry.externalPort,
			Settings:       w.stlsCfg,
			TargetAddr:     net.JoinHostPort("127.0.0.1", strconv.Itoa(entry.internalPort)),
			SendProxyProto: true,
			Users:          singleSTLSUser(want),
			Logger:         w.log,
			IPBlocker:      ipblock.FromContext(w.runCtx),
		})
		if err != nil {
			delete(w.entries, uid)
			failedNew = true
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := srv.Start(w.runCtx); err != nil {
			delete(w.entries, uid)
			failedNew = true
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		entry.srv = srv
	}
	// 若有新用户外层监听启动失败，回滚内部 ss2022 用户表以关闭残留的孤儿回环端口。
	if failedNew {
		surviving := make([]core.User, 0, len(w.entries))
		for uid, cur := range w.entries {
			if want, ok := desired[uid]; ok {
				cu := toCoreUser(want)
				cu.Port = cur.internalPort
				surviving = append(surviving, cu)
			}
		}
		if err := w.inner.UpdateUsers(surviving); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (w *shadowTLSPerUserInbound) PrepareSwitchover() error {
	return w.StopAccepting()
}

func (w *shadowTLSPerUserInbound) KillByIP(match func(netip.Addr) bool) {
	w.mu.Lock()
	srvs := make([]*shadowtls.Server, 0, len(w.entries))
	for _, e := range w.entries {
		if e.srv != nil {
			srvs = append(srvs, e.srv)
		}
	}
	w.mu.Unlock()
	for _, s := range srvs {
		s.KillByIP(match)
	}
}

func (w *shadowTLSPerUserInbound) StopAccepting() error {
	w.mu.Lock()
	entries := make([]*perUserSTLS, 0, len(w.entries))
	for _, e := range w.entries {
		entries = append(entries, e)
	}
	w.mu.Unlock()

	var firstErr error
	for _, e := range entries {
		if e.srv != nil {
			if err := e.srv.StopAccepting(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if stopper, ok := w.inner.(fdpass.AcceptStopper); ok {
		if err := stopper.StopAccepting(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (w *shadowTLSPerUserInbound) Close() error {
	w.mu.Lock()
	entries := make([]*perUserSTLS, 0, len(w.entries))
	for uid, e := range w.entries {
		entries = append(entries, e)
		delete(w.entries, uid)
	}
	cancel := w.cancel
	w.cancel = nil
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var firstErr error
	for _, e := range entries {
		if e.srv != nil {
			if err := e.srv.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if w.inner != nil {
		if err := w.inner.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func singleSTLSUser(c wire.UserCred) []singstls.User {
	name := c.Name
	if name == "" {
		name = strconv.FormatInt(c.ID, 10)
	}
	return []singstls.User{{Name: name, Password: c.ShadowTLSPass}}
}

func toCoreUser(c wire.UserCred) core.User {
	return core.User{
		ID:          c.ID,
		Name:        c.Name,
		Username:    c.Username,
		Password:    c.Password,
		UUID:        c.UUID,
		Key:         c.Key,
		PSK:         c.PSK,
		Port:        c.Port,
		RateUpBps:   c.RateUpBps,
		RateDownBps: c.RateDownBps,
		MaxConns:    c.MaxConns,
	}
}
