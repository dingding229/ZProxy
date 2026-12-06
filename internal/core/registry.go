package core

import (
	"fmt"
	"sort"
	"sync"
)

var (
	regMu     sync.RWMutex
	factories = map[string]InboundFactory{}
)

// Register 由各协议包在 init() 中调用：core.Register(wire.ProtoSocks5, New)。
// Agent 通过空导入 internal/core/proto/all 注册全部协议。
func Register(protocol string, f InboundFactory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := factories[protocol]; dup {
		panic("core: duplicate inbound protocol " + protocol)
	}
	factories[protocol] = f
}

// NewInbound 按协议构造入站。
func NewInbound(cfg InboundConfig, env Env) (Inbound, error) {
	regMu.RLock()
	f, ok := factories[cfg.Protocol]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("core: unsupported protocol %q", cfg.Protocol)
	}
	return f(cfg, env)
}

// Protocols 返回已注册的协议，用于日志与自检。
func Protocols() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(factories))
	for p := range factories {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
