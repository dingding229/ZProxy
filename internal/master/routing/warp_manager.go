package routing

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

type warpKey struct {
	outboundID int64
	nodeID     int64
}

// WarpManager 管理「每节点自动注册」WARP 出站的异步注册、重试与节点删除注销。
type WarpManager struct {
	store   *store.Store
	crypto  *CryptoManager
	client  *WarpClient
	log     *slog.Logger
	onReady func(ctx context.Context, nodeID int64)

	retryDelays []time.Duration

	mu       sync.Mutex
	inFlight map[warpKey]bool
}

func NewWarpManager(
	st *store.Store,
	crypto *CryptoManager,
	client *WarpClient,
	log *slog.Logger,
	onReady func(ctx context.Context, nodeID int64),
) *WarpManager {
	if log == nil {
		log = slog.Default()
	}
	if client == nil {
		client = &WarpClient{}
	}
	return &WarpManager{
		store:       st,
		crypto:      crypto,
		client:      client,
		log:         log,
		onReady:     onReady,
		retryDelays: []time.Duration{2 * time.Second, 5 * time.Second},
		inFlight:    make(map[warpKey]bool),
	}
}

// SetRetryDelays 允许测试缩短重试间隔。
func (m *WarpManager) SetRetryDelays(delays []time.Duration) {
	m.mu.Lock()
	m.retryDelays = delays
	m.mu.Unlock()
}

// EnsureForNode 检查 (outboundID, nodeID) 是否已注册；若未就绪则异步触发注册并在成功后回调 onReady。
func (m *WarpManager) EnsureForNode(ctx context.Context, outboundID, nodeID int64) {
	if m == nil || outboundID <= 0 || nodeID <= 0 {
		return
	}
	if acc, err := m.store.GetWarpAccount(ctx, outboundID, nodeID); err == nil && acc.Status == store.WarpStatusReady && acc.SettingsEnc != "" {
		return
	}

	k := warpKey{outboundID: outboundID, nodeID: nodeID}
	m.mu.Lock()
	if m.inFlight[k] {
		m.mu.Unlock()
		return
	}
	m.inFlight[k] = true
	delays := append([]time.Duration(nil), m.retryDelays...)
	m.mu.Unlock()

	_ = m.store.UpsertWarpAccount(ctx, store.WarpAccount{
		OutboundID: outboundID,
		NodeID:     nodeID,
		Status:     store.WarpStatusPending,
		Error:      "",
	})

	go m.runRegister(outboundID, nodeID, delays)
}

func (m *WarpManager) runRegister(outboundID, nodeID int64, delays []time.Duration) {
	defer safego.Recover(m.log, "routing.warp_register", "outbound_id", outboundID, "node_id", nodeID)
	defer func() {
		m.mu.Lock()
		delete(m.inFlight, warpKey{outboundID: outboundID, nodeID: nodeID})
		m.mu.Unlock()
	}()

	attempts := len(delays) + 1
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			time.Sleep(delays[i-1])
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		// 确认节点与出站仍存在
		if _, err := m.store.GetNode(ctx, nodeID); err != nil {
			cancel()
			return
		}
		ob, err := m.store.GetOutbound(ctx, outboundID)
		if err != nil {
			cancel()
			return
		}
		apiVer, _ := m.store.GetSetting(ctx, SettingWarpAPIVersion)
		reg, err := m.client.RegisterWarp(ctx, apiVer)
		if err != nil {
			cancel()
			lastErr = err
			m.log.Warn("auto warp register attempt failed",
				"outbound_id", outboundID, "node_id", nodeID, "attempt", i+1, "err", err)
			continue
		}

		// 若出站全局配置里指定了 mtu / domain_strategy，合并进节点配置
		var baseCfg struct {
			MTU            int    `json:"mtu"`
			DomainStrategy string `json:"domain_strategy"`
		}
		if json.Unmarshal([]byte(ob.SettingsJSON), &baseCfg) == nil {
			if baseCfg.MTU > 0 {
				reg.Settings.MTU = baseCfg.MTU
			}
			if baseCfg.DomainStrategy != "" {
				reg.Settings.DomainStrategy = baseCfg.DomainStrategy
			}
		}

		rawSettings, _ := json.Marshal(reg.Settings)
		encSettings, err := m.crypto.EncryptOutboundSettings(wire.OutboundTypeWireGuard, rawSettings)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("encrypt warp settings: %w", err)
			m.log.Warn("encrypt warp settings failed", "outbound_id", outboundID, "node_id", nodeID, "err", err)
			continue
		}
		tokenEnc, err := m.crypto.EncryptString(reg.Token)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("encrypt warp token: %w", err)
			m.log.Warn("encrypt warp token failed", "outbound_id", outboundID, "node_id", nodeID, "err", err)
			continue
		}

		if err := m.store.UpsertWarpAccount(ctx, store.WarpAccount{
			OutboundID:  outboundID,
			NodeID:      nodeID,
			Status:      store.WarpStatusReady,
			Error:       "",
			DeviceID:    reg.DeviceID,
			TokenEnc:    tokenEnc,
			License:     reg.License,
			SettingsEnc: encSettings,
		}); err != nil {
			cancel()
			lastErr = err
			m.log.Warn("save warp account failed", "outbound_id", outboundID, "node_id", nodeID, "err", err)
			continue
		}
		m.log.Info("auto warp register succeeded",
			"outbound_id", outboundID, "node_id", nodeID, "device_id", reg.DeviceID)
		if m.onReady != nil {
			m.onReady(ctx, nodeID)
		}
		cancel()
		return
	}

	// 全部重试失败，落库记录错误
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errMsg := "register failed"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	m.log.Error("auto warp register exhausted retries", "outbound_id", outboundID, "node_id", nodeID, "err", lastErr)
	if uerr := m.store.UpsertWarpAccount(ctx, store.WarpAccount{
		OutboundID: outboundID,
		NodeID:     nodeID,
		Status:     store.WarpStatusFailed,
		Error:      errMsg,
	}); uerr != nil {
		m.log.Warn("save failed warp account state failed", "outbound_id", outboundID, "node_id", nodeID, "err", uerr)
	}
}

// autoWarpOutboundIDs 一次性查询 routeSetID 引用的全部「每节点自动注册」WARP 出站 ID。
func (m *WarpManager) autoWarpOutboundIDs(ctx context.Context, routeSetID int64) []int64 {
	rs, err := m.store.GetRouteSet(ctx, routeSetID)
	if err != nil {
		return nil
	}
	rules, err := m.store.ListRouteRules(ctx, routeSetID)
	if err != nil {
		return nil
	}
	seen := make(map[int64]bool)
	if oid, ok := store.ParseOutboundTagID(rs.DefaultOutbound); ok {
		seen[oid] = true
	}
	for _, r := range rules {
		if r.Enabled {
			if oid, ok := store.ParseOutboundTagID(r.Outbound); ok {
				seen[oid] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	outbounds, err := m.store.ListOutbounds(ctx)
	if err != nil {
		return nil
	}
	var ids []int64
	for _, ob := range outbounds {
		if seen[ob.ID] && ob.Type == wire.OutboundTypeWireGuard && ob.NodeID == nil {
			ids = append(ids, ob.ID)
		}
	}
	return ids
}

// EnsureForNodeRouteSet 扫描节点绑定的路由方案，为其中所有「每节点自动注册」WARP 出站触发异步注册。
func (m *WarpManager) EnsureForNodeRouteSet(ctx context.Context, nodeID, routeSetID int64) {
	if m == nil || nodeID <= 0 || routeSetID <= 0 {
		return
	}
	for _, oid := range m.autoWarpOutboundIDs(ctx, routeSetID) {
		m.EnsureForNode(ctx, oid, nodeID)
	}
}

// EnsureForRouteSetNodes 为绑定到 routeSetID 的所有节点触发自动 WARP 注册检查（L5：仅查一次路由与出站）。
func (m *WarpManager) EnsureForRouteSetNodes(ctx context.Context, routeSetID int64) {
	if m == nil || routeSetID <= 0 {
		return
	}
	autoIDs := m.autoWarpOutboundIDs(ctx, routeSetID)
	if len(autoIDs) == 0 {
		return
	}
	nids, err := m.store.ListNodeIDsByRouteSet(ctx, routeSetID)
	if err != nil {
		return
	}
	for _, nid := range nids {
		for _, oid := range autoIDs {
			m.EnsureForNode(ctx, oid, nid)
		}
	}
}

// UnregisterNodeAccounts 在节点删除前尽力异步注销该节点的所有 WARP 设备（失败不影响删除）。
func (m *WarpManager) UnregisterNodeAccounts(ctx context.Context, nodeID int64) {
	if m == nil || nodeID <= 0 {
		return
	}
	accs, err := m.store.ListWarpAccountsByNode(ctx, nodeID)
	if err != nil || len(accs) == 0 {
		return
	}
	apiVer, _ := m.store.GetSetting(ctx, SettingWarpAPIVersion)
	for _, acc := range accs {
		if acc.DeviceID == "" || acc.TokenEnc == "" {
			continue
		}
		tok, err := m.crypto.DecryptString(acc.TokenEnc)
		if err != nil || tok == "" {
			continue
		}
		devID := acc.DeviceID
		go func() {
			defer safego.Recover(m.log, "routing.warp_unregister", "node_id", nodeID, "device_id", devID)
			dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := m.client.UnregisterDevice(dctx, apiVer, devID, tok); err != nil {
				m.log.Debug("best-effort warp unregister failed", "node_id", nodeID, "device_id", devID, "err", err)
			}
		}()
	}
}
