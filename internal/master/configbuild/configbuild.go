// Package configbuild 根据数据库中的节点、入站与用户数据生成下发给 Agent 的 ConfigApply。
package configbuild

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/master/certs"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// RelayLandingContext 保存端口范围中转在展开时所需的落地侧上下文（支持单跳及多层转发）。
type RelayLandingContext struct {
	LandingNode    store.Node
	Inbound        store.Inbound
	InboundUsers   map[int64]bool
	UserPorts      map[int64]int
	PlanAccess     map[int64]store.PlanRateLimit
	TargetHost     string // 单跳时为落地节点地址，多跳时为直接上游转发节点地址
	TargetPortBase int    // 单跳时为落地端口范围起点 S，多跳时为直接上游转发端口块起点 B_up
}

// Input 包含生成单个节点 ConfigApply 所需的全部输入数据，用于纯函数 Build。
type Input struct {
	Revision       int64
	Inbounds       []store.Inbound
	Forwards       []store.Forward
	Users          []store.User
	InboundUsers   map[int64]map[int64]bool                // inbound_id -> set of user_id
	UserPorts      map[int64]map[int64]int                 // inbound_id -> user_id -> port（通用，覆盖 SS2022 chacha20 与 Snell）
	SnellPorts     map[int64]map[int64]int                 // Deprecated: 兼容旧测试，优先使用 UserPorts
	XHTTPSplits    map[int64]store.XHTTPSplit              // inbound_id -> #12 分离绑定（用于下发时自动补齐 xver=2 与 PROXY 接收）
	UsersWithPlans map[int64]bool                          // 存在任意 user_plans 行的用户集合（PK1）
	PlanAccess     map[int64]map[int64]store.PlanRateLimit // inbound_id -> user_id -> 最高优先级 active 套餐限速（PK1）
	RelayLandings  map[int64]RelayLandingContext           // forward_id (优先) 或 landing inbound_id -> 展开上下文（RL2 / NF2）
	Outbound       *wire.OutboundSpec
	Log            *wire.LogSpec
	Probes         *wire.ProbeSpec
	Outbounds      []wire.OutboundItem
	Routing        *wire.RoutingSpec
	GeoData        *wire.GeoDataSpec
}

// CertResolver 将入站 settings_json 中的 cert_id 展开为内联 cert_pem / key_pem，使 Agent 无感知。
type CertResolver interface {
	ResolveInboundSettings(ctx context.Context, protocol string, raw json.RawMessage) (json.RawMessage, error)
}

// SkippedInbound 记录构建节点配置时因单入站证书解析失败而被跳过的入站。
type SkippedInbound struct {
	InboundID int64
	Tag       string
	Error     string
}

// BuildResult 包含最终生成的 ConfigApply 以及构建过程中被隔离跳过的入站列表。
type BuildResult struct {
	Config  wire.ConfigApply
	Skipped []SkippedInbound
}

// BuildForNode 从数据库读取节点配置并生成 wire.ConfigApply。
func BuildForNode(ctx context.Context, st *store.Store, nodeID int64) (wire.ConfigApply, error) {
	return BuildForNodeWithResolver(ctx, st, nodeID, nil)
}

// BuildForNodeWithResolver 从数据库读取节点配置并用 resolver 展开 cert_id 引用。
func BuildForNodeWithResolver(ctx context.Context, st *store.Store, nodeID int64, resolver CertResolver) (wire.ConfigApply, error) {
	return BuildForNodeWithOptions(ctx, st, nodeID, resolver, nil)
}

// BuildForNodeWithOptions 从数据库读取节点配置，展开 cert_id 与 E2 出站/分流。
func BuildForNodeWithOptions(ctx context.Context, st *store.Store, nodeID int64, resolver CertResolver, decryptor OutboundDecryptor) (wire.ConfigApply, error) {
	res, err := BuildForNodeDetailed(ctx, st, nodeID, resolver, decryptor)
	if err != nil {
		return wire.ConfigApply{}, err
	}
	return res.Config, nil
}

// isDeterministicCertError 判断证书展开错误是否属于确定性的证书/配置故障（可安全跳过该入站）。
// 数据库忙、上下文取消/超时等瞬态错误必须返回 false，交由整节点构建失败并在后续自愈重试，
// 避免误把正在正常工作的入站从节点上撤掉。
func isDeterministicCertError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, certs.ErrCertNeedsReentry) ||
		errors.Is(err, certs.ErrCertInvalid) {
		return true
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	return errors.As(err, &syntaxErr) || errors.As(err, &typeErr)
}

// BuildForNodeDetailed 从数据库读取节点配置，展开 cert_id 与 E2 出站/分流；
// 若单个入站遇到确定性的证书错误（证书不存在、需重新录入、PEM/settings 无效），仅跳过该入站并记录在 Skipped 中，
// 避免阻塞整台节点其余入站和用户变更；数据库忙、ctx 超时/取消等非确定性错误仍返回 error 终止构建。
func BuildForNodeDetailed(ctx context.Context, st *store.Store, nodeID int64, resolver CertResolver, decryptor OutboundDecryptor) (BuildResult, error) {
	node, err := st.GetNode(ctx, nodeID)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: get node %d: %w", nodeID, err)
	}
	var inbounds []store.Inbound
	// 若服务器流量额度超额且动作设为 disable_inbounds，则暂停下发该节点的全部入站（不改写库中 enabled 字段，重置后自动恢复）。
	if !(node.QuotaAction == store.QuotaActionDisableInbounds && node.QuotaExceeded) {
		inbounds, err = st.ListEnabledInboundsByNode(ctx, nodeID)
		if err != nil {
			return BuildResult{}, fmt.Errorf("configbuild: list inbounds: %w", err)
		}
	}
	var skipped []SkippedInbound
	if resolver != nil && len(inbounds) > 0 {
		validInbounds := make([]store.Inbound, 0, len(inbounds))
		for _, inb := range inbounds {
			resolved, rerr := resolver.ResolveInboundSettings(ctx, inb.Protocol, json.RawMessage(inb.SettingsJSON))
			if rerr != nil {
				if isDeterministicCertError(rerr) {
					skipped = append(skipped, SkippedInbound{
						InboundID: inb.ID,
						Tag:       inb.Tag,
						Error:     rerr.Error(),
					})
					continue
				}
				return BuildResult{}, fmt.Errorf("configbuild: resolve cert for inbound %s: %w", inb.Tag, rerr)
			}
			inb.SettingsJSON = string(resolved)
			validInbounds = append(validInbounds, inb)
		}
		inbounds = validInbounds
	}
	users, err := st.ListEnabledUsers(ctx)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: list users: %w", err)
	}
	inbUsers, err := st.ListInboundUserIDsByNode(ctx, nodeID)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: list inbound users: %w", err)
	}
	userPorts, err := st.ListUserPortsByNode(ctx, nodeID)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: list user ports: %w", err)
	}
	forwards, err := st.ListEnabledForwardsByNode(ctx, nodeID)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: list forwards: %w", err)
	}
	outbound := &wire.OutboundSpec{BlockPrivateIP: true}
	if v, err := st.GetSetting(ctx, "block_private_ip"); err == nil && v == "false" {
		outbound.BlockPrivateIP = false
	}
	accessLogKeepDays := 7
	if v, err := st.GetSetting(ctx, "access_log_keep_days"); err == nil && v != "" {
		if d, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && d >= 1 && d <= 90 {
			accessLogKeepDays = d
		}
	}
	logSpec := &wire.LogSpec{Level: "info", AccessLogKeepDays: accessLogKeepDays}
	probes, err := buildProbesForNode(ctx, st, nodeID)
	if err != nil {
		return BuildResult{}, err
	}
	outbounds, routingSpec, geoData, err := BuildRoutingForNode(ctx, st, node, decryptor)
	if err != nil {
		return BuildResult{}, err
	}
	inbIDs := make([]int64, 0, len(inbounds))
	for _, inb := range inbounds {
		inbIDs = append(inbIDs, inb.ID)
	}
	xhttpSplits, err := st.ListXHTTPSplitsByInboundIDs(ctx, inbIDs)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: list xhttp splits: %w", err)
	}
	planAccess, err := st.LoadPlanAccessForNode(ctx, nodeID)
	if err != nil {
		return BuildResult{}, fmt.Errorf("configbuild: load plan access: %w", err)
	}
	relayLandings, err := loadRelayLandingsForForwards(ctx, st, forwards, &planAccess)
	if err != nil {
		return BuildResult{}, err
	}
	return BuildResult{
		Config: Build(Input{
			Revision:       node.Revision,
			Inbounds:       inbounds,
			Forwards:       forwards,
			Users:          users,
			InboundUsers:   inbUsers,
			UserPorts:      userPorts,
			XHTTPSplits:    xhttpSplits,
			UsersWithPlans: planAccess.UsersWithPlans,
			PlanAccess:     planAccess.Allowed,
			RelayLandings:  relayLandings,
			Outbound:       outbound,
			Log:            logSpec,
			Probes:         probes,
			Outbounds:      outbounds,
			Routing:        routingSpec,
			GeoData:        geoData,
		}),
		Skipped: skipped,
	}, nil
}

func loadRelayLandingsForForwards(ctx context.Context, st *store.Store, forwards []store.Forward, basePlanAccess *store.PlanAccessForNode) (map[int64]RelayLandingContext, error) {
	var rangeForwards []store.Forward
	for _, f := range forwards {
		if f.Kind == store.ForwardKindRelay && f.PortSpan > 1 && (f.RelayInboundID != nil || f.RelayForwardID != nil) {
			rangeForwards = append(rangeForwards, f)
		}
	}
	if len(rangeForwards) == 0 {
		return nil, nil
	}

	chains, err := st.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return nil, fmt.Errorf("configbuild: resolve forward chains: %w", err)
	}

	out := make(map[int64]RelayLandingContext, len(rangeForwards))
	inbUsersCache := make(map[int64]map[int64]map[int64]bool)
	userPortsCache := make(map[int64]map[int64]map[int64]int)
	planAccessCache := make(map[int64]store.PlanAccessForNode)

	for _, f := range rangeForwards {
		ch, ok := chains[f.ID]
		if !ok {
			continue
		}
		inb := ch.LandingInbound
		ln := ch.LandingNode
		if _, ok := inbUsersCache[inb.NodeID]; !ok {
			m, err := st.ListInboundUserIDsByNode(ctx, inb.NodeID)
			if err != nil {
				return nil, fmt.Errorf("configbuild: load relay landing inbound users: %w", err)
			}
			inbUsersCache[inb.NodeID] = m
		}
		if _, ok := userPortsCache[inb.NodeID]; !ok {
			m, err := st.ListUserPortsByNode(ctx, inb.NodeID)
			if err != nil {
				return nil, fmt.Errorf("configbuild: load relay landing user ports: %w", err)
			}
			userPortsCache[inb.NodeID] = m
		}
		pa, ok := planAccessCache[inb.NodeID]
		if !ok {
			pa, err = st.LoadPlanAccessForNode(ctx, inb.NodeID)
			if err != nil {
				return nil, fmt.Errorf("configbuild: load relay landing plan access: %w", err)
			}
			planAccessCache[inb.NodeID] = pa
			if basePlanAccess != nil {
				for uid := range pa.UsersWithPlans {
					if basePlanAccess.UsersWithPlans == nil {
						basePlanAccess.UsersWithPlans = make(map[int64]bool)
					}
					basePlanAccess.UsersWithPlans[uid] = true
				}
			}
		}

		var targetHost string
		var targetPortBase int
		if ch.UpstreamForward != nil && ch.UpstreamNode != nil {
			targetHost = strings.TrimSpace(ch.UpstreamNode.RelayAddress)
			if targetHost == "" {
				targetHost = strings.TrimSpace(ch.UpstreamNode.Address)
			}
			targetPortBase = ch.UpstreamForward.Port
		} else {
			targetHost = strings.TrimSpace(ln.RelayAddress)
			if targetHost == "" {
				targetHost = strings.TrimSpace(ln.Address)
			}
			if s, _, ok := store.InboundPortRange(inb.Protocol, inb.SettingsJSON); ok {
				targetPortBase = s
			}
		}

		out[f.ID] = RelayLandingContext{
			LandingNode:    ln,
			Inbound:        inb,
			InboundUsers:   inbUsersCache[inb.NodeID][inb.ID],
			UserPorts:      userPortsCache[inb.NodeID][inb.ID],
			PlanAccess:     pa.Allowed[inb.ID],
			TargetHost:     targetHost,
			TargetPortBase: targetPortBase,
		}
	}
	return out, nil
}

func buildProbesForNode(ctx context.Context, st *store.Store, nodeID int64) (*wire.ProbeSpec, error) {
	targets, err := st.ListEnabledProbeTargets(ctx)
	if err != nil {
		return nil, fmt.Errorf("configbuild: list probe targets: %w", err)
	}
	if len(targets) == 0 {
		return nil, nil
	}
	settings, err := st.GetProbeSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("configbuild: get probe settings: %w", err)
	}

	var nodeAddrByID map[int64]string
	for _, t := range targets {
		if t.Kind == store.ProbeKindNode {
			nodes, err := st.ListNodes(ctx)
			if err != nil {
				return nil, fmt.Errorf("configbuild: list nodes for probes: %w", err)
			}
			nodeAddrByID = make(map[int64]string, len(nodes))
			for _, n := range nodes {
				nodeAddrByID[n.ID] = n.Address
			}
			break
		}
	}

	wireTargets := make([]wire.ProbeTarget, 0, len(targets))
	for _, t := range targets {
		addr := t.Addr
		if t.Kind == store.ProbeKindNode {
			if t.NodeID != nil && *t.NodeID == nodeID {
				continue // 节点探测自己时跳过
			}
			if t.NodeID != nil {
				if curAddr := nodeAddrByID[*t.NodeID]; curAddr != "" {
					if _, port, err := net.SplitHostPort(t.Addr); err == nil && port != "" {
						addr = net.JoinHostPort(curAddr, port)
					}
				}
			}
		}
		if addr == "" {
			continue
		}
		wireTargets = append(wireTargets, wire.ProbeTarget{
			ID:   t.ID,
			Addr: addr,
		})
		if len(wireTargets) >= store.MaxProbeTargets {
			break
		}
	}
	if len(wireTargets) == 0 {
		return nil, nil
	}
	return &wire.ProbeSpec{
		IntervalSec: settings.IntervalSec,
		Count:       settings.Count,
		Targets:     wireTargets,
	}, nil
}

// Build 是纯函数：把入站和用户映射为 wire.ConfigApply。
func Build(in Input) wire.ConfigApply {
	out := wire.ConfigApply{
		Revision: in.Revision,
		Inbounds: make([]wire.InboundSpec, 0, len(in.Inbounds)),
		Outbound: wire.OutboundSpec{BlockPrivateIP: true},
		Log:      wire.LogSpec{Level: "info", AccessLogKeepDays: 7},
	}
	if in.Outbound != nil {
		out.Outbound = *in.Outbound
	}
	if in.Log != nil {
		out.Log = *in.Log
	}

	patchedSettings := patchXHTTPProxyProtocolSettings(in.Inbounds, in.XHTTPSplits)

	for _, inb := range in.Inbounds {
		if !inb.Enabled {
			continue
		}
		listen := inb.Listen
		if listen == "" {
			listen = "::"
		}
		settings := json.RawMessage(inb.SettingsJSON)
		if patched, ok := patchedSettings[inb.ID]; ok {
			settings = patched
		}
		if len(settings) == 0 {
			settings = json.RawMessage("{}")
		}
		port := inb.Port
		var ssMethod string
		shadowTLSEnabled := false
		switch inb.Protocol {
		case wire.ProtoSS2022:
			var s wire.SS2022Settings
			if err := json.Unmarshal(settings, &s); err == nil {
				ssMethod = s.Method
				shadowTLSEnabled = s.ShadowTLS != nil && s.ShadowTLS.Enabled
			}
		case wire.ProtoShadowsocks:
			var s wire.ShadowsocksSettings
			if err := json.Unmarshal(settings, &s); err == nil {
				shadowTLSEnabled = s.ShadowTLS != nil && s.ShadowTLS.Enabled
			}
		case wire.ProtoSnell:
			var s wire.SnellSettings
			if err := json.Unmarshal(settings, &s); err == nil {
				shadowTLSEnabled = s.ShadowTLS != nil && s.ShadowTLS.Enabled
			}
		}
		if inb.Protocol == wire.ProtoSnell || (inb.Protocol == wire.ProtoSS2022 && ssMethod == "2022-blake3-chacha20-poly1305") {
			port = 0
		}

		allowed := in.InboundUsers[inb.ID]
		ports := in.UserPorts[inb.ID]
		if ports == nil {
			ports = in.SnellPorts[inb.ID]
		}
		creds := selectInboundUsers(inb, ssMethod, shadowTLSEnabled, in.Users, allowed, ports, in.UsersWithPlans, in.PlanAccess[inb.ID])

		out.Inbounds = append(out.Inbounds, wire.InboundSpec{
			Tag:       inb.Tag,
			Protocol:  inb.Protocol,
			Listen:    listen,
			Port:      port,
			Settings:  settings,
			Users:     creds,
			AccessLog: inb.AccessLog,
		})
	}

	if len(in.Forwards) > 0 {
		out.Forwards = make([]wire.ForwardSpec, 0, len(in.Forwards))
		for _, f := range in.Forwards {
			if !f.Enabled {
				continue
			}
			listen := f.Listen
			if listen == "" {
				listen = "::"
			}
			balance := f.Balance
			if balance == "" {
				balance = wire.BalanceRoundRobin
			}
			if f.Kind == store.ForwardKindRelay && f.PortSpan > 1 && (f.RelayInboundID != nil || f.RelayForwardID != nil) {
				rc, ok := in.RelayLandings[f.ID]
				if !ok && f.RelayInboundID != nil {
					rc = in.RelayLandings[*f.RelayInboundID]
				}
				expanded := expandRangeRelayForward(f, listen, balance, rc, in.Users, in.UsersWithPlans)
				out.Forwards = append(out.Forwards, expanded...)
				continue
			}
			targets := append([]wire.ForwardTarget(nil), f.Targets...)
			out.Forwards = append(out.Forwards, wire.ForwardSpec{
				ID:          f.ID,
				Tag:         fmt.Sprintf("fwd-%d", f.ID),
				Listen:      listen,
				Port:        f.Port,
				Network:     f.Network,
				Targets:     targets,
				Balance:     balance,
				HealthCheck: f.HealthCheck,
				ConnLog:     f.ConnLog,
				UDPIdleSec:  f.UDPIdleSec,
			})
		}
	}
	if in.Probes != nil && len(in.Probes.Targets) > 0 {
		cp := *in.Probes
		cp.Targets = append([]wire.ProbeTarget(nil), in.Probes.Targets...)
		out.Probes = &cp
	}
	if len(in.Outbounds) > 0 {
		out.Outbounds = append([]wire.OutboundItem(nil), in.Outbounds...)
	}
	if in.Routing != nil {
		cp := *in.Routing
		cp.Rules = append([]wire.RoutingRule(nil), in.Routing.Rules...)
		out.Routing = &cp
	}
	if in.GeoData != nil {
		cp := *in.GeoData
		out.GeoData = &cp
	}
	return out
}

func selectInboundUsers(
	inb store.Inbound,
	ssMethod string,
	shadowTLSEnabled bool,
	users []store.User,
	allowed map[int64]bool,
	ports map[int64]int,
	usersWithPlans map[int64]bool,
	planAccess map[int64]store.PlanRateLimit,
) []wire.UserCred {
	creds := make([]wire.UserCred, 0)
	for _, u := range users {
		if !u.Enabled {
			continue
		}
		if usersWithPlans[u.ID] {
			limit, okPlan := planAccess[u.ID]
			if !okPlan {
				continue
			}
			cred, ok := mapUserCred(inb.Protocol, ssMethod, shadowTLSEnabled, u, ports)
			if !ok {
				continue
			}
			cred.RateUpBps = limit.RateUpBps
			cred.RateDownBps = limit.RateDownBps
			cred.MaxConns = limit.MaxConns
			creds = append(creds, cred)
			continue
		}
		if !inb.AllUsers && !allowed[u.ID] {
			continue
		}
		cred, ok := mapUserCred(inb.Protocol, ssMethod, shadowTLSEnabled, u, ports)
		if !ok {
			continue
		}
		creds = append(creds, cred)
	}
	return creds
}

func expandRangeRelayForward(
	f store.Forward,
	listen, balance string,
	rc RelayLandingContext,
	users []store.User,
	usersWithPlans map[int64]bool,
) []wire.ForwardSpec {
	if rc.Inbound.ID == 0 || !rc.Inbound.Enabled || !rc.LandingNode.Enabled {
		return nil
	}
	if rc.LandingNode.QuotaAction == store.QuotaActionDisableInbounds && rc.LandingNode.QuotaExceeded {
		return nil
	}
	rangeStart, rangeEnd, ok := store.InboundPortRange(rc.Inbound.Protocol, rc.Inbound.SettingsJSON)
	if !ok {
		return nil
	}
	host := strings.TrimSpace(rc.TargetHost)
	if host == "" {
		host = strings.TrimSpace(rc.LandingNode.RelayAddress)
		if host == "" {
			host = strings.TrimSpace(rc.LandingNode.Address)
		}
	}
	if host == "" {
		return nil
	}
	targetPortBase := rc.TargetPortBase
	if targetPortBase <= 0 {
		targetPortBase = rangeStart
	}

	var ssMethod string
	shadowTLSEnabled := false
	switch rc.Inbound.Protocol {
	case wire.ProtoSS2022:
		var s wire.SS2022Settings
		if err := json.Unmarshal([]byte(rc.Inbound.SettingsJSON), &s); err == nil {
			ssMethod = s.Method
			shadowTLSEnabled = s.ShadowTLS != nil && s.ShadowTLS.Enabled
		}
	case wire.ProtoShadowsocks:
		var s wire.ShadowsocksSettings
		if err := json.Unmarshal([]byte(rc.Inbound.SettingsJSON), &s); err == nil {
			shadowTLSEnabled = s.ShadowTLS != nil && s.ShadowTLS.Enabled
		}
	case wire.ProtoSnell:
		var s wire.SnellSettings
		if err := json.Unmarshal([]byte(rc.Inbound.SettingsJSON), &s); err == nil {
			shadowTLSEnabled = s.ShadowTLS != nil && s.ShadowTLS.Enabled
		}
	}

	creds := selectInboundUsers(rc.Inbound, ssMethod, shadowTLSEnabled, users, rc.InboundUsers, rc.UserPorts, usersWithPlans, rc.PlanAccess)
	if len(creds) == 0 {
		return nil
	}
	sort.Slice(creds, func(i, j int) bool { return creds[i].Port < creds[j].Port })

	out := make([]wire.ForwardSpec, 0, len(creds))
	seenOffset := make(map[int]bool, len(creds))
	for _, c := range creds {
		if c.Port < rangeStart || c.Port > rangeEnd {
			continue
		}
		offset := c.Port - rangeStart
		if offset < 0 || offset >= f.PortSpan || seenOffset[offset] {
			continue
		}
		seenOffset[offset] = true
		out = append(out, wire.ForwardSpec{
			ID:          f.ID,
			Tag:         fmt.Sprintf("fwd-%d-%d", f.ID, offset),
			Listen:      listen,
			Port:        f.Port + offset,
			Network:     f.Network,
			Targets:     []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(targetPortBase+offset)), Weight: 1}},
			Balance:     balance,
			HealthCheck: f.HealthCheck,
			ConnLog:     f.ConnLog,
			UDPIdleSec:  f.UDPIdleSec,
		})
	}
	return out
}

func mapUserCred(protocol, ssMethod string, shadowTLSEnabled bool, u store.User, snellPorts map[int64]int) (wire.UserCred, bool) {
	c := wire.UserCred{
		ID:   u.ID,
		Name: u.Name,
	}
	switch protocol {
	case wire.ProtoSocks5:
		c.Username = u.SocksUser
		c.Password = u.SocksPass
	case wire.ProtoVLESS, wire.ProtoVMess, wire.ProtoVLESSReality:
		c.UUID = u.UUID
	case wire.ProtoTrojan, wire.ProtoHysteria2:
		c.Password = u.UUID
	case wire.ProtoShadowsocks:
		c.Password = u.SSKey
		if shadowTLSEnabled {
			if u.ShadowTLSPass == "" {
				return wire.UserCred{}, false
			}
			c.ShadowTLSPass = u.ShadowTLSPass
		}
	case wire.ProtoSS2022:
		k, err := DeriveSS2022UserKey(u.SSKey, ssMethod)
		if err != nil {
			return wire.UserCred{}, false
		}
		c.Key = k
		if ssMethod == "2022-blake3-chacha20-poly1305" {
			port := snellPorts[u.ID]
			if port <= 0 {
				return wire.UserCred{}, false
			}
			c.Port = port
		}
		if shadowTLSEnabled {
			if u.ShadowTLSPass == "" {
				return wire.UserCred{}, false
			}
			c.ShadowTLSPass = u.ShadowTLSPass
		}
	case wire.ProtoAnyTLS:
		c.Password = u.AnyTLSPass
	case wire.ProtoSnell:
		port := snellPorts[u.ID]
		if port <= 0 {
			return wire.UserCred{}, false
		}
		c.PSK = u.SnellPSK
		c.Port = port
		if shadowTLSEnabled {
			if u.ShadowTLSPass == "" {
				return wire.UserCred{}, false
			}
			c.ShadowTLSPass = u.ShadowTLSPass
		}
	default:
		return wire.UserCred{}, false
	}
	return c, true
}

// SS2022KeySize 返回 SS2022 加密方式对应的密钥字节长度。
func SS2022KeySize(method string) (int, error) {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16, nil
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return 32, nil
	default:
		return 0, fmt.Errorf("configbuild: unsupported ss2022 method %q", method)
	}
}

// DeriveSS2022UserKey 按入站加密方式截取用户的 32 字节 SS2022 密钥（aes-128 取前 16 字节，aes-256 取 32 字节）。
func DeriveSS2022UserKey(rawKey, method string) (string, error) {
	wantLen, err := SS2022KeySize(method)
	if err != nil {
		return "", err
	}
	decoded, err := base64.StdEncoding.DecodeString(rawKey)
	if err != nil {
		return "", fmt.Errorf("configbuild: invalid base64 ss2022 key: %w", err)
	}
	if len(decoded) < wantLen {
		return "", fmt.Errorf("configbuild: ss2022 key too short: got %d bytes, need %d", len(decoded), wantLen)
	}
	return base64.StdEncoding.EncodeToString(decoded[:wantLen]), nil
}

// patchXHTTPProxyProtocolSettings 在下发给 Agent 的配置中自动协调 #12 回落与 XHTTP PROXY protocol：
//  1. 对历史上 X2b 创建的 #12 分离绑定，若下行 REALITY 回落规则仍为 xver=0，在下发时自动补齐为 xver=2；
//  2. 对任一启用了 xver>0 回落所指向的本机 XHTTP 入站（或任意 #12 分离 XHTTP 入站），
//     自动在下发的 transport.extra 中注入 acceptProxyProtocol=true（不污染 DB 与客户端订阅）。
func patchXHTTPProxyProtocolSettings(inbounds []store.Inbound, splits map[int64]store.XHTTPSplit) map[int64]json.RawMessage {
	if len(inbounds) == 0 {
		return nil
	}

	portByID := make(map[int64]int, len(inbounds))
	for _, inb := range inbounds {
		if inb.Enabled {
			portByID[inb.ID] = inb.Port
		}
	}

	splitPortsByDownloadID := make(map[int64]map[int]bool)
	for xhttpID, sp := range splits {
		if p := portByID[xhttpID]; p > 0 {
			if splitPortsByDownloadID[sp.DownloadInboundID] == nil {
				splitPortsByDownloadID[sp.DownloadInboundID] = make(map[int]bool)
			}
			splitPortsByDownloadID[sp.DownloadInboundID][p] = true
		}
	}

	patched := make(map[int64]json.RawMessage)
	proxyProtoPorts := make(map[int]bool)

	for _, inb := range inbounds {
		if !inb.Enabled || inb.Protocol != wire.ProtoVLESS {
			continue
		}
		var vs wire.VLESSSettings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &vs); err != nil || len(vs.Fallbacks) == 0 {
			continue
		}
		legacyPorts := splitPortsByDownloadID[inb.ID]
		upgraded := false
		for i := range vs.Fallbacks {
			p, ok := loopbackDestPort(vs.Fallbacks[i].Dest)
			if !ok {
				continue
			}
			if vs.Fallbacks[i].Xver == 0 && legacyPorts[p] {
				vs.Fallbacks[i].Xver = 2
				upgraded = true
			}
			if vs.Fallbacks[i].Xver > 0 {
				proxyProtoPorts[p] = true
			}
		}
		if upgraded {
			if b, err := json.Marshal(vs); err == nil {
				patched[inb.ID] = b
			}
		}
	}

	for _, inb := range inbounds {
		if !inb.Enabled || inb.Protocol != wire.ProtoVLESS {
			continue
		}
		_, isSplit := splits[inb.ID]
		if !isSplit && !proxyProtoPorts[inb.Port] {
			continue
		}
		var vs wire.VLESSSettings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &vs); err != nil || vs.Transport.Type != "xhttp" {
			continue
		}
		extraMap := make(map[string]json.RawMessage)
		if len(vs.Transport.Extra) > 0 && string(vs.Transport.Extra) != "null" {
			_ = json.Unmarshal(vs.Transport.Extra, &extraMap)
		}
		extraMap["acceptProxyProtocol"] = json.RawMessage("true")
		if eb, err := json.Marshal(extraMap); err == nil {
			vs.Transport.Extra = eb
			if b, err := json.Marshal(vs); err == nil {
				patched[inb.ID] = b
			}
		}
	}

	if len(patched) == 0 {
		return nil
	}
	return patched
}

func loopbackDestPort(dest string) (int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(dest))
	if err != nil {
		return 0, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}
