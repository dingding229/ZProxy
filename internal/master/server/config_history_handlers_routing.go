package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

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
			if errors.Is(merr, routing.ErrNeedsReentry) {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "needs_reentry", Message: "密钥已变更导致原凭据无法解密，请重新填写密码或密钥"}
			}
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
		affected, err := s.store.ListNodeIDsAffectedByOutbound(ctx, updated.ID)
		if err != nil {
			return HistoryRestoreResult{}, err
		}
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
	outbounds, lerr := s.store.ListOutbounds(ctx)
	if lerr != nil {
		return HistoryRestoreResult{}, lerr
	}
	validOutbounds := make(map[int64]bool, len(outbounds))
	for _, ob := range outbounds {
		validOutbounds[ob.ID] = true
	}
	validateTag := func(tag string) error {
		if tag == wire.OutboundTagDirect || tag == wire.OutboundTagBlock {
			return nil
		}
		if strings.HasPrefix(tag, "out-") {
			oid, err := strconv.ParseInt(strings.TrimPrefix(tag, "out-"), 10, 64)
			if err != nil || oid <= 0 {
				return fmt.Errorf("invalid outbound tag %q", tag)
			}
			if !validOutbounds[oid] {
				return fmt.Errorf("referenced outbound %q no longer exists", tag)
			}
			return nil
		}
		return fmt.Errorf("invalid outbound tag %q", tag)
	}

	if err := validateTag(snap.DefaultOutbound); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: err.Error()}
	}

	rules := make([]store.RouteRule, 0, len(snap.Rules))
	for i, r := range snap.Rules {
		if err := validateTag(r.Outbound); err != nil {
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
		if s.warpMgr != nil {
			s.warpMgr.EnsureForRouteSetNodes(ctx, updated.ID)
		}
		affected, lerr := s.store.ListNodeIDsByRouteSet(ctx, updated.ID)
		if lerr != nil {
			return HistoryRestoreResult{}, lerr
		}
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
	// 批量校验引用的入站是否存在（L9 避免 N+1 查询）
	if len(snap.InboundIDs) > 0 {
		allInbounds, lerr := s.store.ListAllInbounds(ctx, 0, "")
		if lerr != nil {
			return HistoryRestoreResult{}, lerr
		}
		inbSet := make(map[int64]bool, len(allInbounds))
		for _, inb := range allInbounds {
			inbSet[inb.ID] = true
		}
		for _, iid := range snap.InboundIDs {
			if !inbSet[iid] {
				return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "inbound_not_found", Message: fmt.Sprintf("referenced inbound %d no longer exists", iid)}
			}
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
		if s.hub != nil {
			base := s.baseCtx
			if base == nil {
				base = context.Background()
			}
			s.bgWg.Add(1)
			go func() {
				defer s.bgWg.Done()
				bgCtx, cancel := context.WithTimeout(base, 10*time.Second)
				defer cancel()
				s.hub.ReconcileOnlineIPPolicies(bgCtx)
			}()
		}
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
	if s.hub != nil {
		base := s.baseCtx
		if base == nil {
			base = context.Background()
		}
		s.bgWg.Add(1)
		go func() {
			defer s.bgWg.Done()
			bgCtx, cancel := context.WithTimeout(base, 10*time.Second)
			defer cancel()
			s.hub.ReconcileOnlineIPPolicies(bgCtx)
		}()
	}
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(created.ID, 10),
		Recreated: true,
		Message:   fmt.Sprintf("已重建套餐，新 ID 为 %d", created.ID),
	}, nil
}

// ---------- 5b. AccessRule (V9C) ----------
