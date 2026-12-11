package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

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
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "ip_block",
		Label:   "IP 屏蔽",
		Restore: s.restoreIPBlockFromHistory,
	})
	s.RegisterHistoryType(HistoryTypeSpec{
		Type:    "ip_list",
		Label:   "IP 名单",
		Restore: s.restoreIPListFromHistory,
	})
}

// ---------- 1. Inbound ----------

// recoverLegacyVLESSDecryption 处理旧历史快照中把 VLESS decryption="none" 误脱敏成占位符的情况（H4）：
// 仅当占位符精确匹配 RedactString("none") 时恢复为 "none"，真正的 VLESS Encryption 密钥仍不可恢复。
func recoverLegacyVLESSDecryption(protocol string, raw json.RawMessage) json.RawMessage {
	if protocol != wire.ProtoVLESS || len(raw) == 0 {
		return raw
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return raw
	}
	nonePlaceholder := store.RedactString("none")
	changed := false
	for _, k := range []string{"decryption", "encryption"} {
		if s, ok := m[k].(string); ok && s == nonePlaceholder {
			m[k] = "none"
			changed = true
		}
	}
	if !changed {
		return raw
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return b
}

// filterExistingUserIDs 过滤快照中已被删除的用户 ID，避免回滚入站时触发外键失败（M14）。
func (s *Server) filterExistingUserIDs(ctx context.Context, userIDs []int64) ([]int64, int, error) {
	if len(userIDs) == 0 {
		return nil, 0, nil
	}
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, 0, err
	}
	alive := make(map[int64]bool, len(users))
	for _, u := range users {
		alive[u.ID] = true
	}
	kept := make([]int64, 0, len(userIDs))
	seen := make(map[int64]bool, len(userIDs))
	dropped := 0
	for _, uid := range userIDs {
		if seen[uid] {
			continue
		}
		seen[uid] = true
		if alive[uid] {
			kept = append(kept, uid)
		} else {
			dropped++
		}
	}
	return kept, dropped, nil
}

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

	// 已存在对象的回滚 = 更新
	if exists {
		snapSettings := recoverLegacyVLESSDecryption(snap.Protocol, snap.Settings)
		mergedSettings, merr := restoreRedactedFields(snapSettings, json.RawMessage(existing.SettingsJSON))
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

		userIDs := snap.UserIDs
		var droppedUsers int
		if !snap.AllUsers && len(userIDs) > 0 {
			var ferr error
			userIDs, droppedUsers, ferr = s.filterExistingUserIDs(ctx, userIDs)
			if ferr != nil {
				return HistoryRestoreResult{}, ferr
			}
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
		}, userIDs, nil)
		if uerr != nil {
			return HistoryRestoreResult{}, mapInboundStoreErr(uerr)
		}

		affected := []int64{updated.NodeID}
		affected = append(affected, affectedRelayNodes...)
		if routingNodes, rerr := s.store.ListNodeIDsAffectedByInbound(ctx, updated.ID); rerr == nil && len(routingNodes) > 0 {
			affected = append(affected, routingNodes...)
		}
		msg := ""
		if droppedUsers > 0 {
			msg = fmt.Sprintf("已跳过 %d 个已删除用户", droppedUsers)
		}
		return HistoryRestoreResult{
			ObjectID:        strconv.FormatInt(updated.ID, 10),
			Recreated:       false,
			AffectedNodeIDs: dedupInt64(affected),
			Message:         msg,
		}, nil
	}

	// 已删除对象的回滚 = 重建
	if _, nerr := s.store.GetNode(ctx, snap.NodeID); nerr != nil {
		if errors.Is(nerr, store.ErrNotFound) {
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "node_not_found", Message: fmt.Sprintf("target node %d no longer exists", snap.NodeID)}
		}
		return HistoryRestoreResult{}, nerr
	}
	snapSettings := recoverLegacyVLESSDecryption(snap.Protocol, snap.Settings)
	if redactedPath := findRedactedFieldPath(snapSettings); redactedPath != "" {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusBadRequest,
			Code:    "secret_unrecoverable",
			Message: fmt.Sprintf("cannot recreate deleted inbound because sensitive field settings.%s was redacted", redactedPath),
		}
	}
	validTag, validListen, validPort, errCode, errMsgOrSettings := validateInbound(snap.Tag, snap.Protocol, snap.Listen, snap.Port, snapSettings, nil)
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

	userIDs := snap.UserIDs
	var droppedUsers int
	if !snap.AllUsers && len(userIDs) > 0 {
		var ferr error
		userIDs, droppedUsers, ferr = s.filterExistingUserIDs(ctx, userIDs)
		if ferr != nil {
			return HistoryRestoreResult{}, ferr
		}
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
	}, userIDs, nil)
	if cerr != nil {
		return HistoryRestoreResult{}, mapInboundStoreErr(cerr)
	}
	msg := fmt.Sprintf("已重建入站，新 ID 为 %d", created.ID)
	if droppedUsers > 0 {
		msg += fmt.Sprintf("（已跳过 %d 个已删除用户）", droppedUsers)
	}
	return HistoryRestoreResult{
		ObjectID:        strconv.FormatInt(created.ID, 10),
		Recreated:       true,
		AffectedNodeIDs: []int64{created.NodeID},
		Message:         msg,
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
		if existing.Kind == store.ForwardKindRelay && snap.Kind == store.ForwardKindGeneric {
			targetOpt = &store.ForwardTargetUpdate{ResetToGeneric: true}
		} else if existing.Kind == store.ForwardKindGeneric && snap.Kind == store.ForwardKindRelay {
			return HistoryRestoreResult{}, &HistoryRestoreError{
				Status:  http.StatusBadRequest,
				Code:    "bad_request",
				Message: "cannot convert generic forward to relay via history rollback",
			}
		} else if existing.Kind == store.ForwardKindRelay && (snap.RelayInboundID != nil || snap.RelayForwardID != nil) {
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
		hc := snap.HealthCheck
		connLog := snap.ConnLog
		enabled := snap.Enabled
		item := store.RelayCreateItem{
			NodeID:      snap.NodeID,
			Port:        snap.Port,
			Listen:      strings.TrimSpace(snap.Listen),
			Name:        strings.TrimSpace(snap.Name),
			Network:     strings.TrimSpace(snap.Network),
			HealthCheck: &hc,
			ConnLog:     &connLog,
			UDPIdleSec:  snap.UDPIdleSec,
			Enabled:     &enabled,
			Remark:      snap.Remark,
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
