package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	portCheckRPCTimeout    = 4 * time.Second
	randomPortTotalTimeout = 8 * time.Second
	randomPortMaxRounds    = 5
	randomPortBatchSize    = 8
)

type nodePortCheckResult struct {
	Checked   string              // "bind" | "scan" | "none"
	Conflicts []wire.PortConflict // 已排除 kind=="zproxy" 后的外部冲突
	Warning   string              // checked=="none" 时的中文提示
}

type portCheckSpec struct {
	Network string
	Listen  string
	Ports   []int
	Ranges  []wire.PortRange
	IsRange bool
}

// checkNodePortsLive 在数据库事务之外向目标节点确认指定端口是否真正空闲：
// - 新 Agent（CapPortCheck）：调用 probe.run kind=port_check 实时试绑定，checked="bind"
// - 旧 Agent：回退 port_guard.scan 结果比对（不要求 nft 可用），checked="scan"
// - 离线/超时/失败：checked="none"，返回中文 warning（不阻断保存）
// 注意：kind=="zproxy"（Agent 或其 snell-server 自身监听）按数据库为准，不视为冲突，避免 A/B 交换端口误报。
func (s *Server) checkNodePortsLive(ctx context.Context, node store.Node, req wire.PortCheckReq) nodePortCheckResult {
	if s.hub == nil || !s.hub.Online(node.ID) {
		return nodePortCheckResult{
			Checked: "none",
			Warning: fmt.Sprintf("服务器「%s」离线，未能确认端口是否被占用", node.Name),
		}
	}

	if store.NodeHasCapability(node.CapabilitiesJSON, wire.CapPortCheck) {
		qctx, cancel := context.WithTimeout(ctx, portCheckRPCTimeout)
		defer cancel()
		env, err := s.hub.Request(qctx, node.ID, wire.TypeProbeRun, wire.ProbeRun{
			Kind:       wire.ProbeKindPortCheck,
			TimeoutSec: 3,
			PortCheck:  &req,
		})
		if err != nil {
			return nodePortCheckResult{
				Checked: "none",
				Warning: fmt.Sprintf("服务器「%s」端口检查超时或失败，未能确认端口是否被占用", node.Name),
			}
		}
		if env.Type == wire.TypeError {
			return nodePortCheckResult{
				Checked: "none",
				Warning: fmt.Sprintf("服务器「%s」端口检查失败，未能确认端口是否被占用", node.Name),
			}
		}
		resp, err := wire.DecodeData[wire.ProbeRunResp](env)
		if err != nil || resp.PortCheck == nil {
			return nodePortCheckResult{
				Checked: "none",
				Warning: fmt.Sprintf("服务器「%s」端口检查响应异常，未能确认端口是否被占用", node.Name),
			}
		}
		var conflicts []wire.PortConflict
		for _, c := range resp.PortCheck.Conflicts {
			if strings.EqualFold(c.Kind, "zproxy") {
				continue
			}
			conflicts = append(conflicts, c)
		}
		return nodePortCheckResult{
			Checked:   "bind",
			Conflicts: conflicts,
		}
	}

	// 旧版 Agent 回退：调用 port_guard.scan 获取监听列表并比对（不依赖 nft 可用）
	qctx, cancel := context.WithTimeout(ctx, portCheckRPCTimeout)
	defer cancel()
	env, err := s.hub.Request(qctx, node.ID, wire.TypePortGuardScan, wire.PortGuardScan{})
	if err != nil {
		return nodePortCheckResult{
			Checked: "none",
			Warning: fmt.Sprintf("服务器「%s」旧版 Agent 端口扫描失败，未能确认端口是否被占用", node.Name),
		}
	}
	scanResp, err := wire.DecodeData[wire.PortGuardScanResp](env)
	if err != nil {
		return nodePortCheckResult{
			Checked: "none",
			Warning: fmt.Sprintf("服务器「%s」旧版 Agent 端口扫描响应异常，未能确认端口是否被占用", node.Name),
		}
	}
	if s.portGuard != nil {
		s.portGuard.CacheScanResult(node.ID, scanResp)
	}
	conflicts := matchPortCheckAgainstScan(req, scanResp.Listeners)
	return nodePortCheckResult{
		Checked:   "scan",
		Conflicts: conflicts,
	}
}

func matchPortCheckAgainstScan(req wire.PortCheckReq, listeners []wire.PortGuardListener) []wire.PortConflict {
	normNet, ok := store.NormalizeRandomPortNetwork(req.Network)
	if !ok {
		normNet = wire.ForwardNetTCP
	}
	wantTCP := normNet == wire.ForwardNetTCP || normNet == wire.ForwardNetTCPUDP
	wantUDP := normNet == wire.ForwardNetUDP || normNet == wire.ForwardNetTCPUDP

	exclude := make(map[int]bool, len(req.ExcludePorts))
	for _, p := range req.ExcludePorts {
		exclude[p] = true
	}
	targetPorts := make(map[int]bool)
	for _, p := range req.Ports {
		if p >= 1 && p <= 65535 && !exclude[p] {
			targetPorts[p] = true
		}
	}
	for _, r := range req.Ranges {
		for p := r.Start; p <= r.End && p <= 65535; p++ {
			if p >= 1 && !exclude[p] {
				targetPorts[p] = true
			}
		}
	}
	if len(targetPorts) == 0 {
		return nil
	}

	var conflicts []wire.PortConflict
	seen := make(map[string]bool)
	for _, l := range listeners {
		if !targetPorts[l.Port] || strings.EqualFold(l.Kind, "zproxy") {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(l.Proto))
		if proto == "tcp" && !wantTCP {
			continue
		}
		if proto == "udp" && !wantUDP {
			continue
		}
		key := fmt.Sprintf("%s:%d", proto, l.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		conflicts = append(conflicts, wire.PortConflict{
			Port:    l.Port,
			Proto:   proto,
			Reason:  "in_use",
			Process: l.Process,
			Kind:    l.Kind,
		})
	}
	sort.Slice(conflicts, func(i, j int) bool {
		if conflicts[i].Port != conflicts[j].Port {
			return conflicts[i].Port < conflicts[j].Port
		}
		return conflicts[i].Proto < conflicts[j].Proto
	})
	return conflicts
}

// inboundLivePortSpec 计算入站在节点上实际需要监听的协议与端口（含 Snell / SS2022 ChaCha20 端口段；
// Hysteria2 端口跳跃由 nft redirect 实现，只检查主 UDP 端口）。
func inboundLivePortSpec(protocol, listen string, port int, settingsJSON string) portCheckSpec {
	var raw map[string]any
	_ = json.Unmarshal([]byte(settingsJSON), &raw)
	intSetting := func(k string) int {
		if raw == nil {
			return 0
		}
		if f, ok := raw[k].(float64); ok {
			return int(f)
		}
		return 0
	}
	boolSetting := func(k string, def bool) bool {
		if raw == nil {
			return def
		}
		if b, ok := raw[k].(bool); ok {
			return b
		}
		return def
	}
	strSetting := func(k string) string {
		if raw == nil {
			return ""
		}
		if s, ok := raw[k].(string); ok {
			return s
		}
		return ""
	}

	spec := portCheckSpec{Listen: strings.TrimSpace(listen)}
	switch protocol {
	case wire.ProtoSnell:
		spec.Network = wire.ForwardNetTCPUDP
		s, e := intSetting("port_range_start"), intSetting("port_range_end")
		if s > 0 && e >= s {
			spec.Ranges = []wire.PortRange{{Start: s, End: e}}
			spec.IsRange = true
		} else if port > 0 {
			spec.Ports = []int{port}
		}
	case wire.ProtoSS2022:
		if boolSetting("udp", false) {
			spec.Network = wire.ForwardNetTCPUDP
		} else {
			spec.Network = wire.ForwardNetTCP
		}
		if strSetting("method") == "2022-blake3-chacha20-poly1305" {
			s, e := intSetting("port_range_start"), intSetting("port_range_end")
			if s > 0 && e >= s {
				spec.Ranges = []wire.PortRange{{Start: s, End: e}}
				spec.IsRange = true
			}
		} else if port > 0 {
			spec.Ports = []int{port}
		}
	case wire.ProtoHysteria2:
		// Hysteria2 端口跳跃通过 nftables UDP redirect 实现，节点仅绑定主 UDP 端口
		spec.Network = wire.ForwardNetUDP
		if port > 0 {
			spec.Ports = []int{port}
		}
	case wire.ProtoSocks5, wire.ProtoShadowsocks:
		// Socks5 可另设 UDP 端口，此时主端口只监听 TCP，不检查同号 UDP 以免误拦。
		udpPort := 0
		if protocol == wire.ProtoSocks5 {
			udpPort = intSetting("udp_port")
		}
		if boolSetting("udp", false) && (udpPort == 0 || udpPort == port) {
			spec.Network = wire.ForwardNetTCPUDP
		} else {
			spec.Network = wire.ForwardNetTCP
		}
		if port > 0 {
			spec.Ports = []int{port}
		}
	case wire.ProtoAnyTLS:
		spec.Network = wire.ForwardNetTCP
		if port > 0 {
			spec.Ports = []int{port}
		}
	default:
		if boolSetting("udp", false) {
			spec.Network = wire.ForwardNetTCPUDP
		} else {
			spec.Network = wire.ForwardNetTCP
		}
		if port > 0 {
			spec.Ports = []int{port}
		}
	}
	return spec
}

func forwardLivePortSpec(network, listen string, port, portEnd int) portCheckSpec {
	normNet, ok := store.NormalizeRandomPortNetwork(network)
	if !ok {
		normNet = wire.ForwardNetTCPUDP
	}
	spec := portCheckSpec{
		Network: normNet,
		Listen:  strings.TrimSpace(listen),
	}
	if portEnd > port && port > 0 {
		spec.Ranges = []wire.PortRange{{Start: port, End: portEnd}}
		spec.IsRange = true
	} else if port > 0 {
		spec.Ports = []int{port}
	}
	return spec
}

func expandSpecPorts(spec portCheckSpec) map[int]bool {
	m := make(map[int]bool)
	for _, p := range spec.Ports {
		if p >= 1 && p <= 65535 {
			m[p] = true
		}
	}
	for _, r := range spec.Ranges {
		for p := r.Start; p <= r.End && p <= 65535; p++ {
			if p >= 1 {
				m[p] = true
			}
		}
	}
	return m
}

func normalizeListenAddrForCompare(listen string) string {
	l := strings.TrimSpace(listen)
	if l == "" {
		return "::"
	}
	return l
}

// buildDeltaPortCheckReq 计算编辑/重新启用时真正需要检查的新增或变化端口。
// 若旧对象已启用且监听地址、协议、端口完全未变，返回 needCheck=false。
func buildDeltaPortCheckReq(oldEnabled bool, oldSpec, newSpec portCheckSpec) (bool, wire.PortCheckReq) {
	newPorts := expandSpecPorts(newSpec)
	if len(newPorts) == 0 {
		return false, wire.PortCheckReq{}
	}
	req := wire.PortCheckReq{
		Network: newSpec.Network,
		Listen:  newSpec.Listen,
		Ports:   newSpec.Ports,
		Ranges:  newSpec.Ranges,
	}
	if !oldEnabled {
		return true, req
	}
	sameListen := normalizeListenAddrForCompare(oldSpec.Listen) == normalizeListenAddrForCompare(newSpec.Listen)
	sameNet := oldSpec.Network == newSpec.Network
	oldPorts := expandSpecPorts(oldSpec)
	if sameListen && sameNet {
		var exclude []int
		hasNew := false
		for p := range newPorts {
			if oldPorts[p] {
				exclude = append(exclude, p)
			} else {
				hasNew = true
			}
		}
		if !hasNew {
			return false, wire.PortCheckReq{}
		}
		sort.Ints(exclude)
		req.ExcludePorts = exclude
		return true, req
	}
	// 监听地址或协议变化（如 tcp -> tcp+udp）：保留原端口在 exclude 仅当协议未增且监听不变；
	// 否则检查新配置全部端口（自身进程占用的端口由 kind=="zproxy" 规则放行）。
	return true, req
}

func formatPortConflictMessage(nodeName string, conflicts []wire.PortConflict, isRange bool) string {
	if len(conflicts) == 0 {
		return ""
	}
	prefix := "该服务器"
	if strings.TrimSpace(nodeName) != "" {
		prefix = fmt.Sprintf("服务器「%s」", nodeName)
	}
	if !isRange && len(conflicts) == 1 {
		c := conflicts[0]
		protoLabel := strings.ToUpper(c.Proto)
		switch c.Reason {
		case "permission":
			return fmt.Sprintf("端口 %d 在%s无绑定权限（%s），请更换端口或检查服务器权限", c.Port, prefix, protoLabel)
		case "addr_not_available":
			return fmt.Sprintf("%s上不存在所选监听地址（端口 %d/%s），请检查监听地址", prefix, c.Port, protoLabel)
		default:
			proc := strings.TrimSpace(c.Process)
			if proc == "" {
				proc = "其他程序"
			}
			return fmt.Sprintf("端口 %d 已被%s上的 %s 占用（%s），请更换端口", c.Port, prefix, proc, protoLabel)
		}
	}

	const maxShow = 5
	parts := make([]string, 0, min(len(conflicts), maxShow))
	for i, c := range conflicts {
		if i >= maxShow {
			break
		}
		proc := strings.TrimSpace(c.Process)
		if proc == "" {
			proc = "其他程序"
		}
		switch c.Reason {
		case "permission":
			parts = append(parts, fmt.Sprintf("%d（无权限/%s）", c.Port, strings.ToUpper(c.Proto)))
		case "addr_not_available":
			parts = append(parts, fmt.Sprintf("%d（地址不可用/%s）", c.Port, strings.ToUpper(c.Proto)))
		default:
			parts = append(parts, fmt.Sprintf("%d（%s/%s）", c.Port, proc, strings.ToUpper(c.Proto)))
		}
	}
	tail := ""
	if len(conflicts) > maxShow {
		tail = fmt.Sprintf(" 等共 %d 个端口", len(conflicts))
	}
	return fmt.Sprintf("%s上以下端口不可用：%s%s，请更换端口", prefix, strings.Join(parts, "、"), tail)
}

// findLiveConfirmedRandomPort 先查数据库候选，再经节点实时确认（最多 5 轮，总超时 8 秒）。
// 节点离线/超时时仍返回数据库可用端口，并附 checked="none" 与 warning。
func (s *Server) findLiveConfirmedRandomPort(
	ctx context.Context,
	node store.Node,
	usage *store.NodePorts,
	baseHostOcc []store.HostPortOccupancy,
	network, listen string,
	count int,
	excludeInboundID, excludeForwardID int64,
) (port int, checked string, warning string, err error) {
	totalCtx, cancel := context.WithTimeout(ctx, randomPortTotalTimeout)
	defer cancel()

	extraBusy := make([]store.HostPortOccupancy, len(baseHostOcc))
	copy(extraBusy, baseHostOcc)

	for round := 0; round < randomPortMaxRounds; round++ {
		if totalCtx.Err() != nil {
			break
		}
		var candidates []int
		if count == 1 {
			tempBusy := make([]store.HostPortOccupancy, len(extraBusy))
			copy(tempBusy, extraBusy)
			for i := 0; i < randomPortBatchSize; i++ {
				p, ferr := store.FindRandomFreePortExcluding(usage, tempBusy, network, 1, excludeInboundID, excludeForwardID)
				if ferr != nil {
					if i == 0 {
						return 0, "none", "", ferr
					}
					break
				}
				candidates = append(candidates, p)
				tempBusy = append(tempBusy, store.HostPortOccupancy{Proto: network, Port: p})
			}
		} else {
			p, ferr := store.FindRandomFreePortExcluding(usage, extraBusy, network, count, excludeInboundID, excludeForwardID)
			if ferr != nil {
				return 0, "none", "", ferr
			}
			candidates = []int{p}
		}
		if len(candidates) == 0 {
			return 0, "none", "", store.ErrNoFreePort
		}

		req := wire.PortCheckReq{
			Network: network,
			Listen:  listen,
		}
		if count == 1 {
			req.Ports = candidates
		} else {
			req.Ranges = []wire.PortRange{{Start: candidates[0], End: candidates[0] + count - 1}}
		}

		res := s.checkNodePortsLive(totalCtx, node, req)
		if res.Checked == "none" {
			return candidates[0], "none", res.Warning, nil
		}
		if len(res.Conflicts) == 0 {
			return candidates[0], res.Checked, "", nil
		}

		conflictSet := make(map[int]bool, len(res.Conflicts))
		for _, c := range res.Conflicts {
			conflictSet[c.Port] = true
			extraBusy = append(extraBusy, store.HostPortOccupancy{Proto: c.Proto, Port: c.Port})
		}

		if count == 1 {
			for _, cand := range candidates {
				if !conflictSet[cand] {
					return cand, res.Checked, "", nil
				}
			}
		}
	}
	return 0, "none", "", store.ErrNoFreePort
}

// refineRelaySuggestionsLive 对端口建议结果做节点实时确认，若建议端口在节点上被其他程序占用则跳过并重新找空闲端口。
func (s *Server) refineRelaySuggestionsLive(ctx context.Context, suggestions []store.RelayPortSuggestion, defaultNetwork string) {
	if len(suggestions) == 0 {
		return
	}
	normNet, ok := store.NormalizeRandomPortNetwork(defaultNetwork)
	if !ok {
		normNet = wire.ForwardNetTCPUDP
	}
	for i := range suggestions {
		sg := &suggestions[i]
		if sg.Port <= 0 {
			continue
		}
		node, err := s.store.GetNode(ctx, sg.NodeID)
		if err != nil {
			continue
		}
		count := 1
		if sg.PortEnd > sg.Port {
			count = sg.PortEnd - sg.Port + 1
		}
		req := wire.PortCheckReq{Network: normNet}
		if count == 1 {
			req.Ports = []int{sg.Port}
		} else {
			req.Ranges = []wire.PortRange{{Start: sg.Port, End: sg.PortEnd}}
		}
		res := s.checkNodePortsLive(ctx, node, req)
		if res.Checked == "none" || len(res.Conflicts) == 0 {
			continue
		}
		// 建议端口在节点上被占，改用实时确认的随机空闲端口替代
		usage, uerr := s.store.NodePortUsage(ctx, node.ID)
		if uerr != nil {
			continue
		}
		var baseOcc []store.HostPortOccupancy
		if s.portGuard != nil {
			baseOcc = s.portGuard.KnownHostListeningPorts(ctx, node.ID)
		}
		for _, c := range res.Conflicts {
			baseOcc = append(baseOcc, store.HostPortOccupancy{Proto: c.Proto, Port: c.Port})
		}
		altPort, _, _, ferr := s.findLiveConfirmedRandomPort(ctx, node, usage, baseOcc, normNet, "", count, 0, 0)
		if ferr != nil {
			continue
		}
		sg.Port = altPort
		sg.ConflictAvoided = true
		if count > 1 {
			sg.PortEnd = altPort + count - 1
		} else {
			sg.PortEnd = 0
		}
	}
}

// handleCheckNodePort 只读接口：GET /api/nodes/{id}/check-port
// 供前端端口输入框失焦或变更 500ms 后实时提示「可用 / 已被 xxx 占用 / 未能确认」。
func (s *Server) handleCheckNodePort(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleCheckNodePort", err)
		return
	}

	q := r.URL.Query()
	network, ok := store.NormalizeRandomPortNetwork(q.Get("network"))
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "network must be tcp, udp, or tcp+udp")
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(q.Get("port")))
	if err != nil || port < 1 || port > 65535 {
		writeError(w, http.StatusBadRequest, "bad_request", "port must be between 1 and 65535")
		return
	}
	endPort := port
	if rawEnd := strings.TrimSpace(q.Get("end_port")); rawEnd != "" {
		v, err := strconv.Atoi(rawEnd)
		if err != nil || v < port || v > 65535 || v-port+1 > store.RandomPortMaxCount {
			writeError(w, http.StatusBadRequest, "bad_request", "end_port invalid or range exceeds 1000")
			return
		}
		endPort = v
	}
	listen := strings.TrimSpace(q.Get("listen"))

	var excludeInboundID, excludeForwardID int64
	if raw := strings.TrimSpace(q.Get("exclude_inbound_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid exclude_inbound_id")
			return
		}
		excludeInboundID = v
	}
	if raw := strings.TrimSpace(q.Get("exclude_forward_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid exclude_forward_id")
			return
		}
		excludeForwardID = v
	}

	// 1. 先查数据库占用
	usage, err := s.store.NodePortUsage(ctx, nodeID)
	if err != nil {
		s.serverError(w, r, "handleCheckNodePort", err)
		return
	}
	if dbErr := checkUsageOverlap(usage, network, port, endPort, excludeInboundID, excludeForwardID); dbErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"checked":   "db",
			"message":   dbErr.Error(),
			"conflicts": []wire.PortConflict{},
		})
		return
	}

	// 2. 构建 exclude_ports（编辑自身未变化的端口）
	var excludePorts []int
	if excludeInboundID > 0 {
		if inb, ierr := s.store.GetInbound(ctx, excludeInboundID); ierr == nil && inb.NodeID == nodeID && inb.Enabled {
			spec := inboundLivePortSpec(inb.Protocol, inb.Listen, inb.Port, inb.SettingsJSON)
			for p := range expandSpecPorts(spec) {
				excludePorts = append(excludePorts, p)
			}
		}
	}
	if excludeForwardID > 0 {
		if fwd, ferr := s.store.GetForward(ctx, excludeForwardID); ferr == nil && fwd.NodeID == nodeID && fwd.Enabled {
			spec := forwardLivePortSpec(fwd.Network, fwd.Listen, fwd.Port, fwd.PortEnd())
			for p := range expandSpecPorts(spec) {
				excludePorts = append(excludePorts, p)
			}
		}
	}
	sort.Ints(excludePorts)

	req := wire.PortCheckReq{
		Network:      network,
		Listen:       listen,
		ExcludePorts: excludePorts,
	}
	isRange := endPort > port
	if isRange {
		req.Ranges = []wire.PortRange{{Start: port, End: endPort}}
	} else {
		req.Ports = []int{port}
	}

	res := s.checkNodePortsLive(ctx, node, req)
	if res.Checked == "none" {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": true,
			"checked":   "none",
			"warning":   res.Warning,
			"message":   res.Warning,
			"conflicts": []wire.PortConflict{},
		})
		return
	}
	if len(res.Conflicts) > 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"checked":   res.Checked,
			"message":   formatPortConflictMessage(node.Name, res.Conflicts, isRange),
			"conflicts": res.Conflicts,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"checked":   res.Checked,
		"message":   "",
		"conflicts": []wire.PortConflict{},
	})
}

// formatUsageConflict 把数据库占用翻译成面板提示，只展示显示名称，不暴露内部 tag 与 ID。
func formatUsageConflict(a store.PortAllocation, proto string) string {
	kind := "入站"
	if a.Kind == "forward" {
		kind = "转发"
	}
	ports := strconv.Itoa(a.Start)
	if a.End > a.Start {
		ports = fmt.Sprintf("%d–%d", a.Start, a.End)
	}
	return fmt.Sprintf("%s 已被%s「%s」占用（%s）", ports, kind, a.Name, strings.ToUpper(proto))
}

func checkUsageOverlap(usage *store.NodePorts, network string, start, end int, excludeInboundID, excludeForwardID int64) error {
	if usage == nil {
		return nil
	}
	checkTCP := network == wire.ForwardNetTCP || network == wire.ForwardNetTCPUDP
	checkUDP := network == wire.ForwardNetUDP || network == wire.ForwardNetTCPUDP
	checkList := func(proto string, list []store.PortAllocation) error {
		for _, a := range list {
			if a.BelongsTo("inbound", excludeInboundID) || a.BelongsTo("forward", excludeForwardID) {
				continue
			}
			if start <= a.End && a.Start <= end {
				return errors.New(formatUsageConflict(a, proto))
			}
		}
		return nil
	}
	if checkTCP {
		if err := checkList("tcp", usage.TCP); err != nil {
			return err
		}
	}
	if checkUDP {
		if err := checkList("udp", usage.UDP); err != nil {
			return err
		}
	}
	return nil
}

// checkRelayItemsLiveBeforeCreate 在批量创建中转/多跳转发前，对所有启用且指定端口的节点执行实时端口检查。
// 任一节点存在外部占用时汇总全部冲突节点并返回非空 conflictMsg（整批不落库）；节点离线/超时返回 warnings。
func (s *Server) checkRelayItemsLiveBeforeCreate(ctx context.Context, items []store.RelayCreateItem, defaultNet string, span int) (conflictMsg string, warnings []string) {
	var conflictMsgs []string
	for _, it := range items {
		if it.Enabled != nil && !*it.Enabled {
			continue
		}
		if it.Port <= 0 {
			continue
		}
		node, err := s.store.GetNode(ctx, it.NodeID)
		if err != nil {
			continue
		}
		effNet := strings.TrimSpace(it.Network)
		if effNet == "" {
			effNet = defaultNet
		}
		portEnd := 0
		if span > 1 {
			portEnd = it.Port + span - 1
		}
		spec := forwardLivePortSpec(effNet, it.Listen, it.Port, portEnd)
		res := s.checkNodePortsLive(ctx, node, wire.PortCheckReq{
			Network: spec.Network,
			Listen:  spec.Listen,
			Ports:   spec.Ports,
			Ranges:  spec.Ranges,
		})
		if len(res.Conflicts) > 0 {
			conflictMsgs = append(conflictMsgs, formatPortConflictMessage(node.Name, res.Conflicts, spec.IsRange))
		} else if res.Warning != "" {
			warnings = append(warnings, res.Warning)
		}
	}
	if len(conflictMsgs) > 0 {
		return strings.Join(conflictMsgs, "；"), nil
	}
	return "", warnings
}

// checkRestoredObjectPortWarnings 在配置历史回滚成功后对入站/转发做非阻断端口告警检查。
func (s *Server) checkRestoredObjectPortWarnings(ctx context.Context, objectType, objectID string) []string {
	id, err := strconv.ParseInt(strings.TrimSpace(objectID), 10, 64)
	if err != nil || id <= 0 {
		return nil
	}
	switch objectType {
	case "inbound":
		inb, err := s.store.GetInbound(ctx, id)
		if err != nil || !inb.Enabled {
			return nil
		}
		node, err := s.store.GetNode(ctx, inb.NodeID)
		if err != nil {
			return nil
		}
		spec := inboundLivePortSpec(inb.Protocol, inb.Listen, inb.Port, inb.SettingsJSON)
		res := s.checkNodePortsLive(ctx, node, wire.PortCheckReq{
			Network: spec.Network,
			Listen:  spec.Listen,
			Ports:   spec.Ports,
			Ranges:  spec.Ranges,
		})
		if len(res.Conflicts) > 0 {
			return []string{formatPortConflictMessage(node.Name, res.Conflicts, spec.IsRange)}
		}
		if res.Warning != "" {
			return []string{res.Warning}
		}
	case "forward":
		fwd, err := s.store.GetForward(ctx, id)
		if err != nil || !fwd.Enabled {
			return nil
		}
		node, err := s.store.GetNode(ctx, fwd.NodeID)
		if err != nil {
			return nil
		}
		spec := forwardLivePortSpec(fwd.Network, fwd.Listen, fwd.Port, fwd.PortEnd())
		res := s.checkNodePortsLive(ctx, node, wire.PortCheckReq{
			Network: spec.Network,
			Listen:  spec.Listen,
			Ports:   spec.Ports,
			Ranges:  spec.Ranges,
		})
		if len(res.Conflicts) > 0 {
			return []string{formatPortConflictMessage(node.Name, res.Conflicts, spec.IsRange)}
		}
		if res.Warning != "" {
			return []string{res.Warning}
		}
	}
	return nil
}

