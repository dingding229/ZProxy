package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// registerDefaultHistoryTypes 注册所有内置配置对象类型。
// V9C（访问规则）合并后只需补充一行 s.RegisterHistoryType(...) 即可纳入历史与回滚。
func (s *Server) registerDefaultHistoryTypes() {
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "inbound",
		Label:   "入站",
		Restore: s.restoreInboundFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "forward",
		Label:   "转发",
		Restore: s.restoreForwardFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "outbound",
		Label:   "出站",
		Restore: s.restoreOutboundFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "route_set",
		Label:   "分流规则",
		Restore: s.restoreRouteSetFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "plan",
		Label:   "套餐",
		Restore: s.restorePlanFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "node",
		Label:   "节点",
		Restore: s.restoreNodeFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "setting",
		Label:   "系统设置",
		Restore: s.restoreSettingFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "access_rule",
		Label:   "访问规则",
		Restore: s.restoreAccessRuleFromHistory,
	})
}

// ---------- 1. Inbound ----------

func (s *Server) restoreInboundFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.InboundSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid inbound snapshot"}
	}
	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	existing, err := s.store.GetInbound(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	if exists {
		mergedSettings, merr := restoreRedactedFields(snap.Settings, json.RawMessage(existing.SettingsJSON))
		if merr != nil {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid inbound settings in snapshot"}
		}
		validTag, validListen, validPort, errCode, errMsgOrSettings := validateInbound(snap.Tag, snap.Protocol, snap.Listen, snap.Port, mergedSettings, &existing)
		if errCode != "" {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: errCode, Message: errMsgOrSettings}
		}
		if cCode, cMsg := s.validateCertRefForInbound(ctx, snap.Protocol, errMsgOrSettings); cCode != "" {
			st := http.StatusBadRequest
			if cCode == "internal_error" {
				st = http.StatusInternalServerError
			}
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: st, Code: cCode, Message: cMsg}
		}
		validName, nameErr := validateInboundName(snap.Name)
		if nameErr != "" {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: nameErr}
		}

		updated, affectedRelayNodes, uerr := s.store.UpdateInboundWithRelaysAndSplit(ctx, store.Inbound{
			ID:           existing.ID,
			NodeID:       existing.NodeID,
			Tag:          validTag,
			Name:         validName,
			Protocol:     snap.Protocol,
			Listen:       validListen,
			Port:         validPort,
			SettingsJSON: errMsgOrSettings,
			AccessLog:    snap.AccessLog,
			AllUsers:     snap.AllUsers,
			Enabled:      snap.Enabled,
			Sort:         snap.Sort,
		}, snap.UserIDs, nil)
		if uerr != nil {
			return HistoryRestoreResult{}, mapInboundStoreErr(uerr)
		}

		affected := []int64{updated.NodeID}
		affected = append(affected, affectedRelayNodes...)
		if routingNodes, rerr := s.store.ListNodeIDsAffectedByInbound(ctx, updated.ID); rerr == nil && len(routingNodes) > 0 {
			affected = append(affected, routingNodes...)
		}
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
		}, nil
	}

	// 已删除对象的回滚 = 重建
	if _, nerr := s.store.GetNode(ctx, snap.NodeID); nerr != nil {
		if errors.Is(nerr, store.ErrNotFound) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "node_not_found", Message: fmt.Sprintf("target node %d no longer exists", snap.NodeID)}
		}
		return HistoryRestoreResult{}, nerr
	}
	if redactedPath := findRedactedFieldPath(snap.Settings); redactedPath != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusBadRequest,
			Code:    "secret_unrecoverable",
			Message: fmt.Sprintf("cannot recreate deleted inbound because sensitive field settings.%s was redacted", redactedPath),
		}
	}
	validTag, validListen, validPort, errCode, errMsgOrSettings := validateInbound(snap.Tag, snap.Protocol, snap.Listen, snap.Port, snap.Settings, nil)
	if errCode != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: errCode, Message: errMsgOrSettings}
	}
	if cCode, cMsg := s.validateCertRefForInbound(ctx, snap.Protocol, errMsgOrSettings); cCode != "" {
		st := http.StatusBadRequest
		if cCode == "internal_error" {
			st = http.StatusInternalServerError
		}
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: st, Code: cCode, Message: cMsg}
	}
	validName, nameErr := validateInboundName(snap.Name)
	if nameErr != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: nameErr}
	}

	created, cerr := s.store.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       snap.NodeID,
		Tag:          validTag,
		Name:         validName,
		Protocol:     snap.Protocol,
		Listen:       validListen,
		Port:         validPort,
		SettingsJSON: errMsgOrSettings,
		AccessLog:    snap.AccessLog,
		AllUsers:     snap.AllUsers,
		Enabled:      snap.Enabled,
		Sort:         snap.Sort,
	}, snap.UserIDs, nil)
	if cerr != nil {
		return HistoryRestoreResult{}, mapInboundStoreErr(cerr)
	}
	return HistoryRestoreResult{
		ObjectID:        strconv.FormatInt(created.ID, 10),
		Recreated:       true,
		AffectedNodeIDs: []int64{created.NodeID},
		Message:         fmt.Sprintf("已重建入站，新 ID 为 %d", created.ID),
	}, nil
}

func mapInboundStoreErr(err error) error {
	var inUseErr *store.InboundInUseError
	if errors.As(err, &inUseErr) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "inbound_in_use", Message: inUseErr.Error()}
	}
	if errors.Is(err, store.ErrSplitInvalid) {
		return &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: err.Error()}
	}
	if errors.Is(err, store.ErrRelayUnsupported) {
		return &HistoryRestoreError{Status: http.StatusBadRequest, Code: "relay_unsupported", Message: err.Error()}
	}
	if errors.Is(err, store.ErrRelayPortConflict) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "relay_port_conflict", Message: err.Error()}
	}
	if errors.Is(err, store.ErrPortRangeExhausted) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "port_range_exhausted", Message: "port range exhausted: not enough free ports for users"}
	}
	var pce *store.PortConflictError
	if errors.As(err, &pce) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "port_conflict", Message: pce.Error()}
	}
	if errors.Is(err, store.ErrPortConflict) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "port_conflict", Message: "port is already in use on this node"}
	}
	if errors.Is(err, store.ErrConflict) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "inbound tag already exists on this node"}
	}
	return err
}

// ---------- 2. Forward ----------

func (s *Server) restoreForwardFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.ForwardSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid forward snapshot"}
	}
	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	var targets []wire.ForwardTarget
	if len(snap.Targets) > 0 {
		_ = json.Unmarshal(snap.Targets, &targets)
	}

	existing, err := s.store.GetForward(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	nodeID := snap.NodeID
	if exists {
		nodeID = existing.NodeID
	}
	node, nerr := s.store.GetNode(ctx, nodeID)
	if nerr != nil {
		if errors.Is(nerr, store.ErrNotFound) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "node_not_found", Message: fmt.Sprintf("target node %d no longer exists", nodeID)}
		}
		return HistoryRestoreResult{}, nerr
	}

	if exists {
		v, errCode, errMsg := validateForward(forwardInput{
			Name:        snap.Name,
			Listen:      snap.Listen,
			Port:        snap.Port,
			Network:     snap.Network,
			Targets:     targets,
			Balance:     snap.Balance,
			HealthCheck: snap.HealthCheck,
			ConnLog:     snap.ConnLog,
			UDPIdleSec:  snap.UDPIdleSec,
			Remark:      snap.Remark,
		}, node.Address)
		if errCode != "" {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: errCode, Message: errMsg}
		}

		var targetOpt *store.ForwardTargetUpdate
		if existing.Kind == store.ForwardKindRelay && (snap.RelayInboundID != nil || snap.RelayForwardID != nil) {
			if snap.RelayForwardID != nil {
				targetOpt = &store.ForwardTargetUpdate{RelayForwardID: snap.RelayForwardID}
			} else if snap.RelayInboundID != nil {
				targetOpt = &store.ForwardTargetUpdate{RelayInboundID: snap.RelayInboundID}
			}
		}

		updated, affectedDown, uerr := s.store.UpdateForwardWithCascade(ctx, store.Forward{
			ID:          existing.ID,
			NodeID:      existing.NodeID,
			Name:        v.Name,
			Listen:      v.Listen,
			Port:        v.Port,
			Network:     v.Network,
			Targets:     v.Targets,
			Balance:     v.Balance,
			HealthCheck: v.HealthCheck,
			ConnLog:     v.ConnLog,
			UDPIdleSec:  v.UDPIdleSec,
			Enabled:     snap.Enabled,
			Remark:      v.Remark,
		}, targetOpt)
		if uerr != nil {
			return HistoryRestoreResult{}, mapForwardStoreErr(uerr)
		}
		affected := append([]int64{updated.NodeID}, affectedDown...)
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
		}, nil
	}

	// 已删除转发的回滚 = 重建
	if snap.Kind == store.ForwardKindRelay {
		item := store.RelayCreateItem{
			NodeID:  snap.NodeID,
			Port:    snap.Port,
			Listen:  strings.TrimSpace(snap.Listen),
			Name:    strings.TrimSpace(snap.Name),
			Network: strings.TrimSpace(snap.Network),
		}
		var (
			created  []store.Forward
			affected []int64
			cerr     error
		)
		if snap.RelayForwardID != nil && *snap.RelayForwardID > 0 {
			created, affected, cerr = s.store.CreateChainedRelayForwards(ctx, *snap.RelayForwardID, []store.RelayCreateItem{item})
		} else if snap.RelayInboundID != nil && *snap.RelayInboundID > 0 {
			created, affected, cerr = s.store.CreateRelayForwards(ctx, *snap.RelayInboundID, []store.RelayCreateItem{item})
		} else {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "relay snapshot is missing relay_inbound_id/relay_forward_id"}
		}
		if cerr != nil {
			return HistoryRestoreResult{}, mapForwardStoreErr(cerr)
		}
		if len(created) == 0 {
			return HistoryRestoreResult{}, fmt.Errorf("create relay forward returned empty")
		}
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(created[0].ID, 10),
			Recreated:       true,
			AffectedNodeIDs: dedupInt64(affected),
			Message:         fmt.Sprintf("已重建中转转发，新 ID 为 %d", created[0].ID),
		}, nil
	}

	v, errCode, errMsg := validateForward(forwardInput{
		Name:        snap.Name,
		Listen:      snap.Listen,
		Port:        snap.Port,
		Network:     snap.Network,
		Targets:     targets,
		Balance:     snap.Balance,
		HealthCheck: snap.HealthCheck,
		ConnLog:     snap.ConnLog,
		UDPIdleSec:  snap.UDPIdleSec,
		Remark:      snap.Remark,
	}, node.Address)
	if errCode != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: errCode, Message: errMsg}
	}

	created, cerr := s.store.CreateForward(ctx, store.Forward{
		NodeID:      snap.NodeID,
		Name:        v.Name,
		Listen:      v.Listen,
		Port:        v.Port,
		Network:     v.Network,
		Targets:     v.Targets,
		Balance:     v.Balance,
		HealthCheck: v.HealthCheck,
		ConnLog:     v.ConnLog,
		UDPIdleSec:  v.UDPIdleSec,
		Enabled:     snap.Enabled,
		Remark:      v.Remark,
	})
	if cerr != nil {
		return HistoryRestoreResult{}, mapForwardStoreErr(cerr)
	}
	return HistoryRestoreResult{
		ObjectID:        strconv.FormatInt(created.ID, 10),
		Recreated:       true,
		AffectedNodeIDs: []int64{created.NodeID},
		Message:         fmt.Sprintf("已重建转发规则，新 ID 为 %d", created.ID),
	}, nil
}

func mapForwardStoreErr(err error) error {
	if errors.Is(err, store.ErrForwardChainTooLong) {
		return &HistoryRestoreError{Status: http.StatusBadRequest, Code: "forward_chain_too_long", Message: err.Error()}
	}
	if errors.Is(err, store.ErrForwardChainCycle) || errors.Is(err, store.ErrRelayInvalidNetwork) || errors.Is(err, store.ErrRelaySameNode) || errors.Is(err, store.ErrRelayUnsupported) || errors.Is(err, store.ErrNoFreePort) {
		return &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: err.Error()}
	}
	if errors.Is(err, store.ErrRelayPortConflict) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "relay_port_conflict", Message: err.Error()}
	}
	var pce *store.PortConflictError
	if errors.As(err, &pce) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "port_conflict", Message: pce.Error()}
	}
	if errors.Is(err, store.ErrPortConflict) {
		return &HistoryRestoreError{Status: http.StatusConflict, Code: "port_conflict", Message: err.Error()}
	}
	if errors.Is(err, store.ErrNotFound) {
		return &HistoryRestoreError{Status: http.StatusBadRequest, Code: "reference_not_found", Message: "referenced landing inbound or upstream forward no longer exists"}
	}
	return err
}

// ---------- 3. Outbound ----------

func (s *Server) restoreOutboundFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.OutboundSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid outbound snapshot"}
	}
	snap.Name = strings.TrimSpace(snap.Name)
	snap.Type = strings.TrimSpace(snap.Type)
	if snap.Name == "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "name is required"}
	}
	if len(snap.Settings) == 0 {
		snap.Settings = json.RawMessage("{}")
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	existing, err := s.store.GetOutbound(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	if exists {
		// 将占位符还原为空字符串，然后复用 mergePreservedSecrets 保留当前已加密的密钥/密码
		cleared, _ := restoreRedactedFields(snap.Settings, nil)
		mergedRaw, merr := s.mergePreservedSecrets(snap.Type, existing.SettingsJSON, cleared)
		if merr != nil {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: merr.Error()}
		}
		if verr := validateOutboundPayload(ctx, s.store, snap.Type, snap.NodeID, snap.TargetInboundID, snap.ViaUserID, mergedRaw); verr != nil {
			code := "bad_request"
			if errors.Is(verr, configbuild.ErrOutboundLoop) {
				code = "outbound_loop"
			}
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: code, Message: verr.Error()}
		}
		enc, eerr := s.routingCrypto.EncryptOutboundSettings(snap.Type, mergedRaw)
		if eerr != nil {
			return HistoryRestoreResult{}, eerr
		}
		updated, uerr := s.store.UpdateOutbound(ctx, store.Outbound{
			ID:              existing.ID,
			Name:            snap.Name,
			Type:            snap.Type,
			NodeID:          snap.NodeID,
			TargetInboundID: snap.TargetInboundID,
			ViaUserID:       snap.ViaUserID,
			SettingsJSON:    enc,
			NeedsReentry:    false,
		})
		if uerr != nil {
			if errors.Is(uerr, store.ErrConflict) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "outbound name already exists"}
			}
			return HistoryRestoreResult{}, uerr
		}
		affected, _ := s.store.ListNodeIDsAffectedByOutbound(ctx, updated.ID)
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
		}, nil
	}

	// 重建已删除出站
	if redactedPath := findRedactedFieldPath(snap.Settings); redactedPath != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusBadRequest,
			Code:    "secret_unrecoverable",
			Message: fmt.Sprintf("cannot recreate deleted outbound because sensitive field settings.%s was redacted", redactedPath),
		}
	}
	if verr := validateOutboundPayload(ctx, s.store, snap.Type, snap.NodeID, snap.TargetInboundID, snap.ViaUserID, snap.Settings); verr != nil {
		code := "bad_request"
		if errors.Is(verr, configbuild.ErrOutboundLoop) {
			code = "outbound_loop"
		}
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: code, Message: verr.Error()}
	}
	enc, eerr := s.routingCrypto.EncryptOutboundSettings(snap.Type, snap.Settings)
	if eerr != nil {
		return HistoryRestoreResult{}, eerr
	}
	created, cerr := s.store.CreateOutbound(ctx, store.Outbound{
		Name:            snap.Name,
		Type:            snap.Type,
		NodeID:          snap.NodeID,
		TargetInboundID: snap.TargetInboundID,
		ViaUserID:       snap.ViaUserID,
		SettingsJSON:    enc,
	})
	if cerr != nil {
		if errors.Is(cerr, store.ErrConflict) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "outbound name already exists"}
		}
		return HistoryRestoreResult{}, cerr
	}
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建出站，新 ID 为 %d", created.ID),
	}, nil
}

// ---------- 4. RouteSet ----------

func (s *Server) restoreRouteSetFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.RouteSetSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid route_set snapshot"}
	}
	snap.Name = strings.TrimSpace(snap.Name)
	if snap.Name == "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "name is required"}
	}
	if snap.DefaultOutbound == "" {
		snap.DefaultOutbound = wire.OutboundTagDirect
	}
	if err := s.validateOutboundTagRef(ctx, snap.DefaultOutbound); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: err.Error()}
	}

	rules := make([]store.RouteRule, 0, len(snap.Rules))
	for i, r := range snap.Rules {
		if err := s.validateOutboundTagRef(ctx, r.Outbound); err != nil {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: fmt.Sprintf("rule #%d: %v", i+1, err)}
		}
		condJSON := "{}"
		if len(r.Conditions) > 0 && string(r.Conditions) != "null" {
			condJSON = string(r.Conditions)
		}
		rules = append(rules, store.RouteRule{
			Position:       i + 1,
			Enabled:        r.Enabled,
			Outbound:       r.Outbound,
			ConditionsJSON: condJSON,
			Remark:         r.Remark,
		})
	}

	sniffJSON := "{}"
	if len(snap.Sniffing) > 0 && string(snap.Sniffing) != "null" {
		sniffJSON = string(snap.Sniffing)
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	_, err := s.store.GetRouteSet(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	if exists {
		updated, _, uerr := s.store.UpdateRouteSet(ctx, store.RouteSet{
			ID:              id,
			Name:            snap.Name,
			DefaultOutbound: snap.DefaultOutbound,
			DomainStrategy:  snap.DomainStrategy,
			SniffingJSON:    sniffJSON,
		}, rules)
		if uerr != nil {
			if errors.Is(uerr, store.ErrConflict) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "route set name already exists"}
			}
			return HistoryRestoreResult{}, uerr
		}
		affected, _ := s.store.ListNodeIDsByRouteSet(ctx, updated.ID)
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
		}, nil
	}

	created, _, cerr := s.store.CreateRouteSet(ctx, store.RouteSet{
		Name:            snap.Name,
		DefaultOutbound: snap.DefaultOutbound,
		DomainStrategy:  snap.DomainStrategy,
		SniffingJSON:    sniffJSON,
	}, rules)
	if cerr != nil {
		if errors.Is(cerr, store.ErrConflict) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "route set name already exists"}
		}
		return HistoryRestoreResult{}, cerr
	}
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建分流规则集，新 ID 为 %d", created.ID),
	}, nil
}

func (s *Server) validateOutboundTagRef(ctx context.Context, tag string) error {
	if tag == wire.OutboundTagDirect || tag == wire.OutboundTagBlock {
		return nil
	}
	if strings.HasPrefix(tag, "out-") {
		oid, err := strconv.ParseInt(strings.TrimPrefix(tag, "out-"), 10, 64)
		if err != nil || oid <= 0 {
			return fmt.Errorf("invalid outbound tag %q", tag)
		}
		if _, err := s.store.GetOutbound(ctx, oid); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("referenced outbound %q no longer exists", tag)
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("invalid outbound tag %q", tag)
}

// ---------- 5. Plan ----------

func (s *Server) restorePlanFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.PlanSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid plan snapshot"}
	}
	name, code, msg := validatePlanFields(snap.Name, snap.QuotaBytes, snap.PeriodKind, snap.PeriodDays, snap.ResetDay, snap.CountMode, snap.Multiplier, snap.RateMbps, snap.MaxConns, snap.DurationDays)
	if code != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: code, Message: msg}
	}
	// 校验引用的入站是否存在
	for _, iid := range snap.InboundIDs {
		if _, err := s.store.GetInbound(ctx, iid); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "inbound_not_found", Message: fmt.Sprintf("referenced inbound %d no longer exists", iid)}
			}
			return HistoryRestoreResult{}, err
		}
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	_, err := s.store.GetPlan(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	ipAction := snap.OnlineIPAction
	if ipAction == "" {
		ipAction = "alert"
	}
	planModel := store.Plan{
		ID:             id,
		Name:           name,
		QuotaBytes:     snap.QuotaBytes,
		PeriodKind:     snap.PeriodKind,
		PeriodDays:     snap.PeriodDays,
		ResetDay:       snap.ResetDay,
		CountMode:      snap.CountMode,
		Multiplier:     snap.Multiplier,
		RateMbps:       snap.RateMbps,
		MaxConns:       snap.MaxConns,
		MaxOnlineIPs:   snap.MaxOnlineIPs,
		OnlineIPAction: ipAction,
		DurationDays:   snap.DurationDays,
		Sort:           snap.Sort,
		Note:           strings.TrimSpace(snap.Note),
		InboundIDs:     snap.InboundIDs,
	}

	if exists {
		updated, affectedNodes, uerr := s.store.UpdatePlan(ctx, planModel)
		if uerr != nil {
			if errors.Is(uerr, store.ErrConflict) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "plan name already exists"}
			}
			return HistoryRestoreResult{}, uerr
		}
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.hub.ReconcileOnlineIPPolicies(bgCtx)
		}()
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affectedNodes),
		}, nil
	}

	created, cerr := s.store.CreatePlan(ctx, planModel)
	if cerr != nil {
		if errors.Is(cerr, store.ErrConflict) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "plan name already exists"}
		}
		return HistoryRestoreResult{}, cerr
	}
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.hub.ReconcileOnlineIPPolicies(bgCtx)
	}()
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建套餐，新 ID 为 %d", created.ID),
	}, nil
}

// ---------- 5b. AccessRule (V9C) ----------

func (s *Server) restoreAccessRuleFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.AccessRuleSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid access rule snapshot"}
	}
	mt, pat, act, st, errMsg := validateAccessRuleInput(snap.MatchType, snap.Pattern, snap.Action, snap.ScopeType, snap.ScopeID)
	if errMsg != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: errMsg}
	}
	if st == wire.AccessRuleScopePlan {
		if _, err := s.store.GetPlan(ctx, snap.ScopeID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "plan_not_found", Message: fmt.Sprintf("referenced plan %d no longer exists", snap.ScopeID)}
			}
			return HistoryRestoreResult{}, err
		}
	} else if st == wire.AccessRuleScopeUser {
		if _, err := s.store.GetUser(ctx, snap.ScopeID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "user_not_found", Message: fmt.Sprintf("referenced user %d no longer exists", snap.ScopeID)}
			}
			return HistoryRestoreResult{}, err
		}
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	_, err := s.store.GetAccessRule(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	model := store.AccessRule{
		ID:        id,
		Name:      strings.TrimSpace(snap.Name),
		MatchType: mt,
		Pattern:   pat,
		Action:    act,
		ScopeType: st,
		ScopeID:   snap.ScopeID,
		Priority:  snap.Priority,
		Enabled:   snap.Enabled,
		Remark:    strings.TrimSpace(snap.Remark),
	}

	if exists {
		updated, uerr := s.store.UpdateAccessRule(ctx, model)
		if uerr != nil {
			return HistoryRestoreResult{}, uerr
		}
		s.broadcastAccessRules(ctx)
		return HistoryRestoreResult{
			ObjectID:  strconv.FormatInt(updated.ID, 10),
			Recreated: false,
		}, nil
	}

	created, cerr := s.store.CreateAccessRule(ctx, model)
	if cerr != nil {
		return HistoryRestoreResult{}, cerr
	}
	s.broadcastAccessRules(ctx)
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建访问规则，新 ID 为 %d", created.ID),
	}, nil
}

// ---------- 6. Node ----------

func (s *Server) restoreNodeFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.NodeSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid node snapshot"}
	}
	snap.Name = strings.TrimSpace(snap.Name)
	snap.Address = strings.TrimSpace(snap.Address)
	snap.RelayAddress = strings.TrimSpace(snap.RelayAddress)
	if snap.Name == "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "name cannot be empty"}
	}
	if len([]rune(snap.Name)) > 128 {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "name must not exceed 128 characters"}
	}
	if snap.Address != "" && !isValidNodeAddress(snap.Address) {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_address", Message: "address must be a valid domain name, IPv4, or IPv6"}
	}
	if snap.RelayAddress != "" && !isValidNodeAddress(snap.RelayAddress) {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_address", Message: "relay_address must be a valid domain name, IPv4, or IPv6"}
	}
	countryCode, ccErr := validateNodeCountryCode(snap.CountryCode)
	if ccErr != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_country_code", Message: ccErr}
	}

	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}

	existing, err := s.store.GetNode(ctx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return HistoryRestoreResult{}, err
	}

	quotaCfg := store.NodeQuotaConfig{
		QuotaBytes:      snap.QuotaBytes,
		QuotaResetDay:   snap.QuotaResetDay,
		QuotaMode:       snap.QuotaMode,
		QuotaCalibBytes: snap.QuotaCalibBytes,
		QuotaAction:     snap.QuotaAction,
		RenewPrice:      snap.RenewPrice,
		RenewAt:         snap.RenewAt,
	}

	if snap.RouteSetID != nil && *snap.RouteSetID > 0 {
		if _, rerr := s.store.GetRouteSet(ctx, *snap.RouteSetID); rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "route_set_not_found", Message: fmt.Sprintf("referenced route_set %d no longer exists", *snap.RouteSetID)}
			}
			return HistoryRestoreResult{}, rerr
		}
		if exists {
			if verr := configbuild.ValidateNodeRouteSet(ctx, s.store, existing.ID, *snap.RouteSetID); verr != nil {
				code := "bad_request"
				if errors.Is(verr, configbuild.ErrOutboundLoop) {
					code = "outbound_loop"
				}
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: code, Message: verr.Error()}
			}
		}
	}

	if exists {
		// 保留当前节点的 token_hash 与 token_enc，不回写占位符；回滚地区/名称时自动格式入站名称在同一事务内跟随。
		updated, affectedRelays, _, uerr := s.store.UpdateNodeConfigTxWithRegion(ctx, existing.ID, snap.Name, snap.Address, snap.RelayAddress, countryCode, snap.Enabled, snap.Sort, snap.RouteSetID, quotaCfg, s.planAutoInboundRenames)
		if uerr != nil {
			if errors.Is(uerr, store.ErrConflict) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "node name already exists"}
			}
			return HistoryRestoreResult{}, uerr
		}
		if updated.CountryCode != "" {
			s.BackfillInboundNamesForNode(ctx, updated.ID)
		}
		if !updated.Enabled && s.hub != nil {
			s.hub.Kick(updated.ID)
		}
		affected := append([]int64{updated.ID}, affectedRelays...)
		if routingNodes, rerr := s.store.ListNodeIDsAffectedByTargetNode(ctx, updated.ID); rerr == nil && len(routingNodes) > 0 {
			affected = append(affected, routingNodes...)
		}
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
		}, nil
	}

	// 重建已删除节点：生成全新节点令牌
	token, terr := auth.RandomToken()
	if terr != nil {
		return HistoryRestoreResult{}, terr
	}
	tokenEnc := s.encryptNodeToken(token)
	created, cerr := s.store.CreateNodeWithRegion(ctx, snap.Name, snap.Address, countryCode, auth.HashToken(token), tokenEnc)
	if cerr != nil {
		if errors.Is(cerr, store.ErrConflict) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "conflict", Message: "node name already exists"}
		}
		return HistoryRestoreResult{}, cerr
	}
	// 补写 relay_address / country_code / enabled / sort / route_set / quota（跳过二次历史记录）
	_, _, _, _ = s.store.UpdateNodeConfigTxWithRegion(store.WithoutHistory(ctx), created.ID, snap.Name, snap.Address, snap.RelayAddress, countryCode, snap.Enabled, snap.Sort, snap.RouteSetID, quotaCfg, nil)
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建节点，新 ID 为 %d（已生成全新节点令牌）", created.ID),
	}, nil
}

// ---------- 7. Setting ----------

func (s *Server) restoreSettingFromHistory(ctx context.Context, _ string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var rawMap map[string]string
	if err := json.Unmarshal(snapshot, &rawMap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid settings snapshot"}
	}
	if len(rawMap) == 0 {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "empty settings snapshot"}
	}

	updates := make(map[string]string, len(rawMap))
	trustedProxiesChanged := false
	backupChanged := false
	accessLogKeepChanged := false
	adminPathChanged := false
	nextAdminPath := s.AdminPath()

	for k, v := range rawMap {
		if store.IsRedactedPlaceholder(v) {
			// 敏感设置回滚时保留当前值，不回写占位符
			continue
		}
		switch k {
		case "panel_url", "sub_url":
			norm, err := validateHTTPURL(v)
			if err != nil {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: k + ": " + err.Error()}
			}
			updates[k] = norm
		case "timezone":
			tz := strings.TrimSpace(v)
			if tz != "" {
				if tz == "Local" {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "timezone must be a valid IANA timezone"}
				}
				if _, err := time.LoadLocation(tz); err != nil {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: fmt.Sprintf("invalid timezone %q", tz)}
				}
			}
			updates[k] = tz
		case "trusted_proxies":
			if v != "" {
				var list []string
				if err := json.Unmarshal([]byte(v), &list); err != nil {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "invalid trusted_proxies JSON"}
				}
				for _, entry := range list {
					if _, err := netip.ParsePrefix(entry); err != nil {
						if _, aerr := netip.ParseAddr(entry); aerr != nil {
							return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: fmt.Sprintf("invalid trusted_proxies CIDR %q", entry)}
						}
					}
				}
			}
			updates[k] = v
			trustedProxiesChanged = true
		case "trusted_proxies_auto":
			updates[k] = v
			trustedProxiesChanged = true
		case releasesync.SettingReleaseProxy:
			raw := strings.TrimSpace(v)
			if raw != "" {
				pu, err := url.Parse(raw)
				if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https" && pu.Scheme != "socks5" && pu.Scheme != "socks5h") {
					return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "agent_release_proxy must be a valid http(s) or socks5(h) proxy URL"}
				}
			}
			updates[k] = raw
		case backup.SettingEnabled, backup.SettingTime, backup.SettingKeep:
			updates[k] = v
			backupChanged = true
		case SettingAdminPathKey:
			validPath, verr := ValidateAdminPath(v)
			if verr != nil {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: verr.Error()}
			}
			updates[k] = validPath
			if validPath != s.AdminPath() {
				nextAdminPath = validPath
				adminPathChanged = true
			}
		case store.SettingOnlineIPWindowSec:
			n, perr := strconv.Atoi(strings.TrimSpace(v))
			if perr != nil || n < 60 || n > 3600 {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "online_ip_window_sec must be between 60 and 3600"}
			}
			updates[k] = strconv.Itoa(n)
		case "access_log_keep_days":
			updates[k] = v
			accessLogKeepChanged = true
		case settingSubSecurityKey:
			updates[k] = v
		default:
			updates[k] = v
		}
	}

	if err := s.store.SetSettingsBatch(ctx, updates); err != nil {
		return HistoryRestoreResult{}, err
	}
	if _, ok := updates[settingSubSecurityKey]; ok && s.subSec != nil {
		s.subSec.Reload(ctx)
	}

	if trustedProxiesChanged && s.cfg != nil {
		var saved []string
		if rawTP, err := s.store.GetSetting(ctx, "trusted_proxies"); err == nil && rawTP != "" {
			_ = json.Unmarshal([]byte(rawTP), &saved)
		}
		autoEnabled := s.cfg.TrustedProxiesAuto
		if rawAuto, err := s.store.GetSetting(ctx, "trusted_proxies_auto"); err == nil && rawAuto != "" {
			autoEnabled = !strings.EqualFold(strings.TrimSpace(rawAuto), "false")
		}
		_ = s.cfg.UpdateTrustedProxies(saved, autoEnabled)
	}
	if backupChanged && s.backup != nil {
		s.backup.NotifySettingsChanged()
	}
	var msg string
	if adminPathChanged {
		s.SetAdminPath(nextAdminPath)
		s.log.Info("admin_path rolled back", "admin_path", nextAdminPath)
		msg = fmt.Sprintf("管理后台路径已回滚为 %s，请使用新路径重新登录", nextAdminPath)
	}
	var affected []int64
	if accessLogKeepChanged && s.hub != nil {
		affected = s.hub.OnlineNodeIDs()
	}

	return HistoryRestoreResult{
		ObjectID:        "global",
		Recreated:       false,
		AffectedNodeIDs: dedupInt64(affected),
		Message:         msg,
	}, nil
}

func dedupInt64(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(in))
	out := make([]int64, 0, len(in))
	for _, v := range in {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
