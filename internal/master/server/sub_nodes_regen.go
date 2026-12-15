package server

import (
	"net/http"
	"sort"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

type regenerateSubNodeItem struct {
	ID                int64  `json:"id"`
	Kind              string `json:"kind"`
	InboundID         int64  `json:"inbound_id"`
	OldName           string `json:"old_name"`
	NewName           string `json:"new_name"`
	Changed           bool   `json:"changed"`
	Custom            bool   `json:"custom"`
	InboundNameCustom bool   `json:"inbound_name_custom"`
	Cascaded          bool   `json:"cascaded,omitempty"`
}

type regenerateSubNodePlan struct {
	items              []regenerateSubNodeItem
	clearSubNodeIDs    []int64
	inboundUpdates     []store.InboundNameUpdate
	changedCount       int
	customCount        int
	inboundCustomCount int
}

// planRegenerateSubNodeNames 是干跑预览（dry_run=true）与实际执行（dry_run=false）共用的唯一纯计算函数，
// 保证预览结果与实际执行结果完全一致。
// selectedIDs == nil 表示预览全部订阅节点；非 nil 时仅处理 selectedIDs 中的节点及其关联入站，
// 同时计算同一入站下其他订阅节点的连带变化（Cascaded=true）。
func planRegenerateSubNodeNames(
	allSubNodes []store.SubNode,
	allInbounds []store.Inbound,
	nodesByID map[int64]store.Node,
	directTmpl, relayTmpl string,
	resolver subscription.NodeCountryResolver,
	selectedIDs map[int64]bool,
) regenerateSubNodePlan {
	isDryRun := selectedIDs == nil

	// 1. 收集需要重新生成自动入站名的目标入站集合
	targetInbounds := make(map[int64]bool)
	for _, sn := range allSubNodes {
		if isDryRun || selectedIDs[sn.ID] {
			targetInbounds[sn.InboundID] = true
		}
	}

	// 2. 按节点分组入站，判断每个入站是否自定义名称，并为目标自动入站计算唯一新名称
	inboundsByNode := make(map[int64][]store.Inbound)
	for _, ib := range allInbounds {
		inboundsByNode[ib.NodeID] = append(inboundsByNode[ib.NodeID], ib)
	}
	nodeIDs := make([]int64, 0, len(inboundsByNode))
	for nid := range inboundsByNode {
		nodeIDs = append(nodeIDs, nid)
	}
	sort.Slice(nodeIDs, func(i, j int) bool { return nodeIDs[i] < nodeIDs[j] })

	inboundCustom := make(map[int64]bool, len(allInbounds))
	newInboundName := make(map[int64]string, len(allInbounds))
	var inboundUpdates []store.InboundNameUpdate

	for _, nid := range nodeIDs {
		node, hasNode := nodesByID[nid]
		ibs := inboundsByNode[nid]
		sort.Slice(ibs, func(i, j int) bool { return ibs[i].ID < ibs[j].ID })

		var flag string
		if hasNode {
			code := ""
			if resolver != nil {
				code = resolver(node)
			} else {
				code = subscription.EffectiveNodeCountryCode(nil, node)
			}
			flag = ipgeo.CountryFlagEmoji(code)
		}

		// Pass 1: 判断自动/自定义；非目标入站与自定义入站的名称先占坑
		isAuto := make(map[int64]bool, len(ibs))
		newBaseByID := make(map[int64]string, len(ibs))
		used := make(map[string]bool, len(ibs))
		for _, ib := range ibs {
			protoLabel := subscription.ProtocolDisplayName(ib.Protocol, ib.SettingsJSON)
			curName := strings.TrimSpace(ib.Name)
			auto := hasNode && isAutoInboundName(curName, node.Name, protoLabel)
			isAuto[ib.ID] = auto
			inboundCustom[ib.ID] = !auto
			if auto {
				newBaseByID[ib.ID] = formatAutoInboundName(flag, node.Name, protoLabel)
			}
			if !auto || !targetInbounds[ib.ID] {
				if curName != "" {
					used[curName] = true
				}
				newInboundName[ib.ID] = ib.Name
			}
		}

		// Pass 2: 已经符合当前规则（相同国旗、节点名、协议及合法序号）的目标自动入站保持原名与原序号，确保幂等
		kept := make(map[int64]bool, len(ibs))
		for _, ib := range ibs {
			if !isAuto[ib.ID] || !targetInbounds[ib.ID] {
				continue
			}
			curName := strings.TrimSpace(ib.Name)
			if curName != "" && matchesAutoInboundBase(curName, newBaseByID[ib.ID]) && !used[curName] {
				used[curName] = true
				newInboundName[ib.ID] = ib.Name
				kept[ib.ID] = true
			}
		}

		// Pass 3: 其余目标自动入站按 ID 升序分配唯一名称
		for _, ib := range ibs {
			if !isAuto[ib.ID] || !targetInbounds[ib.ID] || kept[ib.ID] {
				continue
			}
			picked := pickUniqueAutoInboundName(newBaseByID[ib.ID], used)
			used[picked] = true
			newInboundName[ib.ID] = picked
			if picked != ib.Name {
				inboundUpdates = append(inboundUpdates, store.InboundNameUpdate{
					InboundID: ib.ID,
					NewName:   picked,
				})
			}
		}
	}

	// 3. 计算每个订阅节点的 old_name 与 new_name（与订阅输出使用同一个渲染函数）
	plan := regenerateSubNodePlan{
		items:          make([]regenerateSubNodeItem, 0, len(allSubNodes)),
		inboundUpdates: inboundUpdates,
	}
	for _, sn := range allSubNodes {
		_, oldName := subscription.RenderSubNodeNamesWithResolver(sn, directTmpl, relayTmpl, resolver)
		isSelected := isDryRun || selectedIDs[sn.ID]
		isCustom := strings.TrimSpace(sn.Name) != ""
		inbCustom := inboundCustom[sn.InboundID]

		sim := sn
		if isSelected && isCustom {
			sim.Name = ""
			plan.clearSubNodeIDs = append(plan.clearSubNodeIDs, sn.ID)
		}
		if updatedInbName, ok := newInboundName[sn.InboundID]; ok {
			sim.InboundName = updatedInbName
		}

		_, newName := subscription.RenderSubNodeNamesWithResolver(sim, directTmpl, relayTmpl, resolver)
		changed := newName != oldName
		cascaded := !isDryRun && !isSelected && changed

		item := regenerateSubNodeItem{
			ID:                sn.ID,
			Kind:              sn.Kind,
			InboundID:         sn.InboundID,
			OldName:           oldName,
			NewName:           newName,
			Changed:           changed,
			Custom:            isCustom,
			InboundNameCustom: inbCustom,
			Cascaded:          cascaded,
		}
		if isDryRun {
			plan.items = append(plan.items, item)
			if changed {
				plan.changedCount++
			}
			if isCustom && changed {
				plan.customCount++
			}
			if inbCustom {
				plan.inboundCustomCount++
			}
		} else if isSelected || cascaded {
			plan.items = append(plan.items, item)
			if changed || (isSelected && isCustom) {
				plan.changedCount++
			}
		}
	}

	return plan
}

func (s *Server) handleRegenerateSubNodeNames(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		DryRun bool    `json:"dry_run"`
		IDs    []int64 `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	var selectedIDs map[int64]bool
	if !req.DryRun {
		if len(req.IDs) == 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "ids is required when dry_run is false")
			return
		}
		if len(req.IDs) > 2000 {
			writeError(w, http.StatusBadRequest, "bad_request", "too many ids")
			return
		}
		selectedIDs = make(map[int64]bool, len(req.IDs))
		for _, id := range req.IDs {
			if id <= 0 {
				writeError(w, http.StatusBadRequest, "bad_request", "ids must contain positive integers")
				return
			}
			if selectedIDs[id] {
				writeError(w, http.StatusBadRequest, "bad_request", "duplicate id in ids")
				return
			}
			selectedIDs[id] = true
		}
	}

	ctx := r.Context()
	allSubNodes, err := s.store.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		s.serverError(w, r, "handleRegenerateSubNodeNames.listSubNodes", err)
		return
	}
	if !req.DryRun {
		existing := make(map[int64]bool, len(allSubNodes))
		for _, sn := range allSubNodes {
			existing[sn.ID] = true
		}
		for _, id := range req.IDs {
			if !existing[id] {
				writeError(w, http.StatusBadRequest, "bad_request", "sub_node id not found")
				return
			}
		}
	}

	allInbounds, err := s.store.ListAllInbounds(ctx, 0, "")
	if err != nil {
		s.serverError(w, r, "handleRegenerateSubNodeNames.listInbounds", err)
		return
	}
	allNodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.serverError(w, r, "handleRegenerateSubNodeNames.listNodes", err)
		return
	}
	nodesByID := make(map[int64]store.Node, len(allNodes))
	for _, n := range allNodes {
		nodesByID[n.ID] = n
	}

	directTmpl, _ := s.store.GetSetting(ctx, subscription.SettingNameTemplateDirect)
	relayTmpl, _ := s.store.GetSetting(ctx, subscription.SettingNameTemplateRelay)
	resolver := s.nodeCountryResolver()

	plan := planRegenerateSubNodeNames(allSubNodes, allInbounds, nodesByID, directTmpl, relayTmpl, resolver, selectedIDs)

	if req.DryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"dry_run":              true,
			"items":                plan.items,
			"changed_count":        plan.changedCount,
			"custom_count":         plan.customCount,
			"inbound_custom_count": plan.inboundCustomCount,
		})
		return
	}

	clearedSubNodes, updatedInbounds, err := s.store.ApplyRegenerateSubNodeNamesTx(ctx, plan.clearSubNodeIDs, plan.inboundUpdates)
	if err != nil {
		s.serverError(w, r, "handleRegenerateSubNodeNames.apply", err)
		return
	}

	cascadedItems := make([]regenerateSubNodeItem, 0)
	changedItems := make([]regenerateSubNodeItem, 0, len(plan.items))
	for _, it := range plan.items {
		if it.Cascaded {
			cascadedItems = append(cascadedItems, it)
		}
		if it.Changed || (selectedIDs[it.ID] && it.Custom) {
			changedItems = append(changedItems, it)
		}
	}

	s.audit(ctx, admin.Username, "sub_node.regenerate_names", "batch", map[string]any{
		"selected_count":    len(req.IDs),
		"updated_count":     len(changedItems),
		"updated_sub_nodes": clearedSubNodes,
		"updated_inbounds":  updatedInbounds,
		"cascaded_count":    len(cascadedItems),
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"dry_run":           false,
		"updated_count":     len(changedItems),
		"updated_sub_nodes": clearedSubNodes,
		"updated_inbounds":  updatedInbounds,
		"items":             plan.items,
		"cascaded_items":    cascadedItems,
	})
}
