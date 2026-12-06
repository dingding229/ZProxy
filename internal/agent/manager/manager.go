// Package manager 负责 Agent 侧入站配置差异计算、热更新、重建与 applied.json 持久化。
package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type managedInbound struct {
	spec    wire.InboundSpec
	inbound core.Inbound
}

type Manager struct {
	dataDir     string
	appliedPath string
	log         *slog.Logger

	outbound *direct.Outbound
	stats    *stats.Stats
	tracker  *tracker.Tracker
	router   *router.Router

	mu       sync.Mutex
	inbounds map[string]*managedInbound
	revision atomic.Int64
}

func New(dataDir string, log *slog.Logger) *Manager {
	out := direct.New(direct.Config{BlockPrivateIP: true})
	st := stats.New()
	tr := tracker.New()
	rt := router.New(out, tr, st, log)

	return &Manager{
		dataDir:     dataDir,
		appliedPath: filepath.Join(dataDir, "applied.json"),
		log:         log,
		outbound:    out,
		stats:       st,
		tracker:     tr,
		router:      rt,
		inbounds:    make(map[string]*managedInbound),
	}
}

func (m *Manager) Stats() *stats.Stats       { return m.stats }
func (m *Manager) Tracker() *tracker.Tracker { return m.tracker }
func (m *Manager) Revision() int64           { return m.revision.Load() }

// LoadApplied 在启动时从 DataDir/applied.json 恢复上次已应用的配置。
func (m *Manager) LoadApplied(ctx context.Context) error {
	b, err := os.ReadFile(m.appliedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("manager: read applied.json: %w", err)
	}
	var cfg wire.ConfigApply
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("manager: parse applied.json: %w", err)
	}
	res := m.Apply(ctx, cfg)
	if !res.OK {
		m.log.Warn("restored applied.json with inbound errors", "revision", cfg.Revision, "errors", len(res.Errors))
	} else {
		m.log.Info("restored applied.json", "revision", cfg.Revision, "inbounds", len(cfg.Inbounds))
	}
	return nil
}

// Apply 计算期望配置与当前状态的差异，按需新增、关闭、热更新用户或重建入站。
func (m *Manager) Apply(ctx context.Context, cfg wire.ConfigApply) wire.ConfigResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.outbound.UpdateConfig(direct.Config{
		DisableIPv6:    cfg.Outbound.DisableIPv6,
		BlockPrivateIP: cfg.Outbound.BlockPrivateIP,
		DNS:            cfg.Outbound.DNS,
	})

	desired := make(map[string]wire.InboundSpec, len(cfg.Inbounds))
	for _, spec := range cfg.Inbounds {
		desired[spec.Tag] = spec
	}

	// 1. 关闭已删除的入站
	for tag, cur := range m.inbounds {
		if _, ok := desired[tag]; !ok {
			if err := cur.inbound.Close(); err != nil {
				m.log.Warn("close removed inbound failed", "tag", tag, "err", err)
			}
			m.tracker.KillUsersNotIn(tag, nil)
			delete(m.inbounds, tag)
		}
	}

	var errs []wire.InboundError

	// 2. 新增、热更新或重建入站
	for _, spec := range cfg.Inbounds {
		cur, exists := m.inbounds[spec.Tag]
		if exists && sameNonUserSpec(cur.spec, spec) {
			if !sameUsers(cur.spec.Users, spec.Users) {
				coreUsers := toCoreUsers(spec.Users)
				if err := cur.inbound.UpdateUsers(coreUsers); err != nil {
					errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
					continue
				}
				allowed := make(map[int64]bool, len(spec.Users))
				for _, u := range spec.Users {
					allowed[u.ID] = true
				}
				m.tracker.KillUsersNotIn(spec.Tag, allowed)
				cur.spec = spec
			}
			continue
		}

		// 非用户字段有变更：先关闭旧入站再启动新的
		if exists {
			if err := cur.inbound.Close(); err != nil {
				m.log.Warn("close inbound before rebuild failed", "tag", spec.Tag, "err", err)
			}
			m.tracker.KillUsersNotIn(spec.Tag, nil)
			delete(m.inbounds, spec.Tag)
		}

		inb, err := m.startInboundWithRetry(ctx, spec)
		if err != nil {
			errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
			continue
		}
		m.inbounds[spec.Tag] = &managedInbound{
			spec:    spec,
			inbound: inb,
		}
	}

	m.revision.Store(cfg.Revision)

	if err := m.saveApplied(cfg); err != nil {
		m.log.Warn("persist applied.json failed", "err", err)
	}

	return wire.ConfigResult{
		Revision: cfg.Revision,
		OK:       len(errs) == 0,
		Errors:   errs,
	}
}

func (m *Manager) startInboundWithRetry(ctx context.Context, spec wire.InboundSpec) (core.Inbound, error) {
	inbCfg := core.InboundConfig{
		Tag:      spec.Tag,
		Protocol: spec.Protocol,
		Listen:   spec.Listen,
		Port:     spec.Port,
		Settings: spec.Settings,
		Users:    toCoreUsers(spec.Users),
	}
	env := core.Env{
		Handler: m.router,
		Logger:  m.log,
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		inb, err := core.NewInbound(inbCfg, env)
		if err != nil {
			return nil, err
		}
		if err := inb.Start(ctx); err != nil {
			lastErr = err
			if attempt < 4 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
			continue
		}
		return inb, nil
	}
	return nil, lastErr
}

func (m *Manager) saveApplied(cfg wire.ConfigApply) error {
	if m.dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.dataDir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.appliedPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.appliedPath)
}

func (m *Manager) Close() {
	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds))
	for tag, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
		delete(m.inbounds, tag)
	}
	m.mu.Unlock()

	for _, inb := range inbounds {
		_ = inb.Close()
	}
}

func sameNonUserSpec(a, b wire.InboundSpec) bool {
	if a.Tag != b.Tag || a.Protocol != b.Protocol || a.Listen != b.Listen || a.Port != b.Port || a.AccessLog != b.AccessLog {
		return false
	}
	return bytes.Equal(bytes.TrimSpace(a.Settings), bytes.TrimSpace(b.Settings))
}

func sameUsers(a, b []wire.UserCred) bool {
	return reflect.DeepEqual(a, b)
}

func toCoreUsers(creds []wire.UserCred) []core.User {
	out := make([]core.User, 0, len(creds))
	for _, c := range creds {
		out = append(out, core.User{
			ID:       c.ID,
			Name:     c.Name,
			Username: c.Username,
			Password: c.Password,
			UUID:     c.UUID,
			Key:      c.Key,
			PSK:      c.PSK,
			Port:     c.Port,
		})
	}
	return out
}
