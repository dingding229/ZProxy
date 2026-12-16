package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

const (
	maxBatchUserIDs        = 500
	batchIdempotencyTTL    = 10 * time.Minute
	batchIdempotencyMaxCap = 1000
	batchExecTimeout       = 2 * time.Minute
)

// ---------- 请求 / 响应结构 ----------

type batchUsersRequest struct {
	RequestID  string          `json:"request_id"`
	DryRun     bool            `json:"dry_run"`
	LookupOnly bool            `json:"lookup_only,omitempty"`
	UserIDs    []int64         `json:"user_ids"`
	Action     string          `json:"action"`
	Params     json.RawMessage `json:"params"`
}

type batchRenewParams struct {
	PlanID int64 `json:"plan_id"`
	Days   int   `json:"days"`
}

type batchAddTrafficParams struct {
	PlanID int64 `json:"plan_id"`
	Bytes  int64 `json:"bytes"`
}

type batchResetUsageParams struct {
	PlanID int64 `json:"plan_id"`
}

type batchAssignPlanParams struct {
	PlanID         int64  `json:"plan_id"`
	Expires        string `json:"expires"` // template | days | permanent
	Days           int    `json:"days"`
	Priority       int    `json:"priority"`
	AllowDuplicate bool   `json:"allow_duplicate"`
	Note           string `json:"note"`
}

type batchChangePlanParams struct {
	FromPlanID int64 `json:"from_plan_id"`
	ToPlanID   int64 `json:"to_plan_id"`
	KeepExpiry *bool `json:"keep_expiry"`
}

type batchDeleteParams struct {
	ConfirmCount int `json:"confirm_count"`
}

type batchPlanSnapshot struct {
	ID         int64  `json:"id,omitempty"`
	PlanID     int64  `json:"plan_id"`
	PlanName   string `json:"plan_name"`
	Status     string `json:"status"`
	ExpiresAt  int64  `json:"expires_at"`
	QuotaBytes int64  `json:"quota_bytes"`
	ExtraBytes int64  `json:"extra_bytes"`
	UsedBytes  int64  `json:"used_bytes"`
}

type batchItemSnapshot struct {
	Enabled *bool               `json:"enabled,omitempty"`
	Status  string              `json:"status,omitempty"`
	Plans   []batchPlanSnapshot `json:"plans,omitempty"`
	Note    string              `json:"note,omitempty"`
}

type batchUserResult struct {
	UserID  int64              `json:"user_id"`
	Name    string             `json:"name"`
	Status  string             `json:"status"` // ok | skipped | failed
	Code    string             `json:"code,omitempty"`
	Message string             `json:"message"`
	Before  *batchItemSnapshot `json:"before,omitempty"`
	After   *batchItemSnapshot `json:"after,omitempty"`
}

type batchSummary struct {
	OK      int `json:"ok"`
	Skipped int `json:"skipped"`
	Failed  int `json:"failed"`
}

type batchUsersResponse struct {
	BatchID string            `json:"batch_id"`
	Summary batchSummary      `json:"summary"`
	Results []batchUserResult `json:"results"`
}

// ---------- 幂等管理器、恢复维护屏障与单并发锁 ----------

type batchIdempotencyEntry struct {
	fingerprint   string
	inProgress    bool
	resultUnknown bool
	dbGen         uint64
	createdAt     time.Time
	expiresAt     time.Time
	resp          batchUsersResponse
}

type userBatchManager struct {
	execMu             sync.Mutex
	cacheMu            sync.Mutex
	entries            map[string]*batchIdempotencyEntry
	cacheGen           uint64
	maintaining        bool
	now                func() time.Time
	execTimeout        time.Duration
	maxCap             int
	beforeExecLockHook func() // 仅测试用：在获取执行锁前触发（R2-06）
}

func newUserBatchManager() *userBatchManager {
	return &userBatchManager{
		entries:     make(map[string]*batchIdempotencyEntry),
		now:         time.Now,
		execTimeout: batchExecTimeout,
		maxCap:      batchIdempotencyMaxCap,
	}
}

// BeginMaintenance 进入恢复维护屏障（H04）：先禁止新批量任务进入，再等待在途批次释放执行锁。
func (m *userBatchManager) BeginMaintenance(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.cacheMu.Lock()
	m.maintaining = true
	m.cacheMu.Unlock()

	// 等待在途批次退出（可响应 ctx 取消）
	acquired := make(chan struct{})
	go func() {
		m.execMu.Lock()
		close(acquired)
	}()
	select {
	case <-acquired:
		return nil
	case <-ctx.Done():
		// 取消维护请求：恢复允许新批次，并在后台等锁到手后立刻释放
		m.cacheMu.Lock()
		m.maintaining = false
		m.cacheMu.Unlock()
		go func() {
			<-acquired
			m.execMu.Unlock()
		}()
		return ctx.Err()
	}
}

// EndMaintenance 退出恢复维护屏障，释放执行锁并恢复允许新批量任务（H04）。
func (m *userBatchManager) EndMaintenance() {
	if m == nil {
		return
	}
	m.cacheMu.Lock()
	m.maintaining = false
	m.cacheMu.Unlock()
	m.execMu.Unlock()
}

// Reset 递增代次并清空内存态（数据库恢复后调用，持久化记录由 Server.OnDatabaseRestored 清空，避免旧代次任务回填新库）。
func (m *userBatchManager) Reset() {
	if m == nil {
		return
	}
	m.cacheMu.Lock()
	m.cacheGen++
	clear(m.entries)
	m.cacheMu.Unlock()
}

func (m *userBatchManager) currentCacheGen() uint64 {
	m.cacheMu.Lock()
	g := m.cacheGen
	m.cacheMu.Unlock()
	return g
}

// ---------- 严格参数解析与校验 ----------

type parsedBatchSpec struct {
	requestID   string
	dryRun      bool
	lookupOnly  bool
	userIDs     []int64
	action      string
	fingerprint string

	renew      batchRenewParams
	addTraffic batchAddTrafficParams
	resetUsage batchResetUsageParams
	assignPlan batchAssignPlanParams
	changePlan struct {
		fromPlanID int64
		toPlanID   int64
		keepExpiry bool
	}
	del batchDeleteParams

	// 校验阶段预查好的模板（确保存在且避免循环内重复查）
	targetPlan store.Plan
	fromPlan   store.Plan
}

func decodeStrictParams(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data in params")
	}
	return nil
}

func dedupPositiveUserIDs(raw []int64) ([]int64, error) {
	if len(raw) == 0 {
		return nil, errors.New("user_ids 不能为空")
	}
	out := make([]int64, 0, len(raw))
	seen := make(map[int64]struct{}, len(raw))
	for _, id := range raw {
		if id <= 0 {
			return nil, errors.New("user_ids 包含无效的用户 ID")
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, errors.New("user_ids 不能为空")
	}
	if len(out) > maxBatchUserIDs {
		return nil, fmt.Errorf("单次批量最多操作 %d 名用户", maxBatchUserIDs)
	}
	return out, nil
}

func parseBatchRequestBasic(req batchUsersRequest) (*parsedBatchSpec, error) {
	if req.LookupOnly && req.DryRun {
		return nil, errors.New("lookup_only 与 dry_run 不能同时为 true")
	}
	reqID := strings.TrimSpace(req.RequestID)
	if !req.DryRun {
		if reqID == "" || len(reqID) > 128 {
			return nil, errors.New("正式执行必须提供有效的 request_id（1–128 字符）")
		}
	} else if len(reqID) > 128 {
		return nil, errors.New("request_id 长度不能超过 128 字符")
	}

	userIDs, err := dedupPositiveUserIDs(req.UserIDs)
	if err != nil {
		return nil, err
	}

	action := strings.TrimSpace(req.Action)
	spec := &parsedBatchSpec{
		requestID:  reqID,
		dryRun:     req.DryRun,
		lookupOnly: req.LookupOnly,
		userIDs:    userIDs,
		action:     action,
	}

	var canonicalParams any

	switch action {
	case "enable", "disable":
		var p struct{}
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("params 包含未知字段或格式错误")
		}
		canonicalParams = map[string]any{}

	case "renew":
		var p batchRenewParams
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("renew 参数格式错误或包含未知字段")
		}
		if p.PlanID < 0 {
			return nil, errors.New("plan_id 不能为负数")
		}
		if p.Days < 1 || p.Days > 3650 {
			return nil, errors.New("续期天数须在 1–3650 之间")
		}
		spec.renew = p
		canonicalParams = p

	case "add_traffic":
		var p batchAddTrafficParams
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("add_traffic 参数格式错误或包含未知字段")
		}
		if p.PlanID < 0 {
			return nil, errors.New("plan_id 不能为负数")
		}
		if p.Bytes <= 0 || p.Bytes > store.MaxBatchTrafficBytes {
			return nil, errors.New("追加流量须大于 0 且不超过 1 PiB")
		}
		spec.addTraffic = p
		canonicalParams = p

	case "reset_usage":
		var p batchResetUsageParams
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("reset_usage 参数格式错误或包含未知字段")
		}
		if p.PlanID < 0 {
			return nil, errors.New("plan_id 不能为负数")
		}
		spec.resetUsage = p
		canonicalParams = p

	case "assign_plan":
		var p batchAssignPlanParams
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("assign_plan 参数格式错误或包含未知字段")
		}
		if p.PlanID <= 0 {
			return nil, errors.New("请选择要开通的套餐模板")
		}
		if p.Expires == "" {
			p.Expires = "template"
		}
		switch p.Expires {
		case "template", "permanent":
			if p.Days != 0 {
				return nil, errors.New("仅当 expires=days 时允许指定 days")
			}
		case "days":
			if p.Days < 1 || p.Days > 3650 {
				return nil, errors.New("有效天数须在 1–3650 之间")
			}
		default:
			return nil, errors.New("expires 须为 template、days 或 permanent")
		}
		if p.Priority < 0 || p.Priority > 10000 {
			return nil, errors.New("优先级须在 0–10000 之间")
		}
		p.Note = strings.TrimSpace(p.Note)
		if utf8.RuneCountInString(p.Note) > maxUserNoteLen {
			return nil, errors.New("备注长度不能超过 1024 字符")
		}
		spec.assignPlan = p
		canonicalParams = p

	case "change_plan":
		var p batchChangePlanParams
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("change_plan 参数格式错误或包含未知字段")
		}
		if p.FromPlanID <= 0 || p.ToPlanID <= 0 {
			return nil, errors.New("from_plan_id 与 to_plan_id 均为必填")
		}
		if p.FromPlanID == p.ToPlanID {
			return nil, errors.New("原套餐与目标套餐不能相同")
		}
		keepExpiry := true
		if p.KeepExpiry != nil {
			keepExpiry = *p.KeepExpiry
		}
		spec.changePlan.fromPlanID = p.FromPlanID
		spec.changePlan.toPlanID = p.ToPlanID
		spec.changePlan.keepExpiry = keepExpiry
		canonicalParams = map[string]any{
			"from_plan_id": p.FromPlanID,
			"to_plan_id":   p.ToPlanID,
			"keep_expiry":  keepExpiry,
		}

	case "delete":
		var p batchDeleteParams
		if err := decodeStrictParams(req.Params, &p); err != nil {
			return nil, errors.New("delete 参数格式错误或包含未知字段")
		}
		if p.ConfirmCount != len(userIDs) {
			return nil, fmt.Errorf("确认删除人数（%d）与所选去重用户数（%d）不一致", p.ConfirmCount, len(userIDs))
		}
		spec.del = p
		canonicalParams = p

	default:
		return nil, errors.New("不支持的批量动作")
	}

	fpBytes, _ := json.Marshal(map[string]any{
		"action":   spec.action,
		"user_ids": spec.userIDs,
		"params":   canonicalParams,
	})
	sum := sha256.Sum256(fpBytes)
	spec.fingerprint = hex.EncodeToString(sum[:])
	return spec, nil
}

func (s *Server) resolveBatchRequestPlans(ctx context.Context, spec *parsedBatchSpec) error {
	switch spec.action {
	case "renew":
		if spec.renew.PlanID > 0 {
			pl, err := s.store.GetPlan(ctx, spec.renew.PlanID)
			if err != nil {
				return errors.New("指定的套餐模板不存在")
			}
			spec.targetPlan = pl
		}
	case "add_traffic":
		if spec.addTraffic.PlanID > 0 {
			pl, err := s.store.GetPlan(ctx, spec.addTraffic.PlanID)
			if err != nil {
				return errors.New("指定的套餐模板不存在")
			}
			spec.targetPlan = pl
		}
	case "reset_usage":
		if spec.resetUsage.PlanID > 0 {
			pl, err := s.store.GetPlan(ctx, spec.resetUsage.PlanID)
			if err != nil {
				return errors.New("指定的套餐模板不存在")
			}
			spec.targetPlan = pl
		}
	case "assign_plan":
		pl, err := s.store.GetPlan(ctx, spec.assignPlan.PlanID)
		if err != nil {
			return errors.New("指定的套餐模板不存在")
		}
		spec.targetPlan = pl
	case "change_plan":
		fromPl, err := s.store.GetPlan(ctx, spec.changePlan.fromPlanID)
		if err != nil {
			return errors.New("原套餐模板不存在")
		}
		toPl, err := s.store.GetPlan(ctx, spec.changePlan.toPlanID)
		if err != nil {
			return errors.New("目标套餐模板不存在")
		}
		spec.fromPlan = fromPl
		spec.targetPlan = toPl
	}
	return nil
}

func newBatchID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "batch-" + hex.EncodeToString(b[:])
}

func toPlanSnapshots(list []store.UserPlan) []batchPlanSnapshot {
	out := make([]batchPlanSnapshot, 0, len(list))
	for _, up := range list {
		out = append(out, batchPlanSnapshot{
			ID:         up.ID,
			PlanID:     up.PlanID,
			PlanName:   up.PlanName,
			Status:     up.Status,
			ExpiresAt:  up.ExpiresAt,
			QuotaBytes: up.QuotaBytes,
			ExtraBytes: up.ExtraBytes,
			UsedBytes:  up.UsedBytes,
		})
	}
	return out
}

func filterPlansByID(list []store.UserPlan, planID int64) []store.UserPlan {
	if planID <= 0 {
		return list
	}
	out := make([]store.UserPlan, 0, len(list))
	for _, up := range list {
		if up.PlanID == planID {
			out = append(out, up)
		}
	}
	return out
}

// ---------- 预览与执行共用逻辑（每用户独立事务） ----------

type batchUserExecOutcome struct {
	result             batchUserResult
	affectedNodes      []int64 // 尚未在 store 事务内 bump revision 的节点
	alreadyBumpedNodes []int64 // 已在 store 事务内 bump revision 的节点（N21：仅通知，不重复 bump）
	needEval           bool
	killOnNodes        []int64
}

func (s *Server) executeBatchForUser(
	ctx context.Context,
	userID int64,
	spec *parsedBatchSpec,
	batchID string,
	actor string,
	ip string,
	nowUnix int64,
	loc *time.Location,
) batchUserExecOutcome {
	u, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  userID,
					Status:  "failed",
					Code:    "not_found",
					Message: "用户不存在",
				},
			}
		}
		s.log.Error("batch get user failed", "batch_id", batchID, "user_id", userID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  userID,
				Status:  "failed",
				Code:    "internal_error",
				Message: "读取用户信息失败",
			},
		}
	}

	switch spec.action {
	case "enable", "disable":
		wantEnabled := spec.action == "enable"
		curEnabled := u.Enabled
		before := &batchItemSnapshot{
			Enabled: &curEnabled,
			Status:  boolStatusLabel(curEnabled),
		}
		if curEnabled == wantEnabled {
			msg := "用户已是启用状态"
			if !wantEnabled {
				msg = "用户已是停用状态"
			}
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "skipped",
					Code:    "already_in_state",
					Message: msg,
					Before:  before,
					After:   before,
				},
			}
		}
		nextEnabled := wantEnabled
		after := &batchItemSnapshot{
			Enabled: &nextEnabled,
			Status:  boolStatusLabel(nextEnabled),
		}
		msg := "将启用用户"
		if !wantEnabled {
			msg = "将停用用户并断开活跃连接"
		}
		if spec.dryRun {
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "ok",
					Message: msg,
					Before:  before,
					After:   after,
				},
			}
		}
		affected, err := s.affectedNodeIDsForUserAll(ctx, u.ID)
		if err != nil {
			s.log.Error("batch query affected nodes failed", "batch_id", batchID, "user_id", u.ID, "err", err)
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "failed",
					Code:    "internal_error",
					Message: "查询受影响服务器失败，未更新状态",
					Before:  before,
				},
			}
		}
		if _, err := s.store.UpdateUserWithSubEntries(ctx, u.ID, u.Name, u.Note, wantEnabled, u.SubEntries); err != nil {
			if errors.Is(err, store.ErrPortRangeExhausted) {
				return batchUserExecOutcome{
					result: batchUserResult{
						UserID:  u.ID,
						Name:    u.Name,
						Status:  "failed",
						Code:    "port_range_exhausted",
						Message: "端口范围已耗尽，无法启用",
						Before:  before,
					},
				}
			}
			s.log.Error("batch update user enabled failed", "batch_id", batchID, "user_id", u.ID, "err", err)
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "failed",
					Code:    "internal_error",
					Message: "更新用户状态失败",
					Before:  before,
				},
			}
		}
		s.audit(ctx, actor, "user.update", u.Name, map[string]any{
			"user_id":  u.ID,
			"enabled":  wantEnabled,
			"batch_id": batchID,
		}, ip)
		doneMsg := "已启用"
		var killNodes []int64
		if !wantEnabled {
			doneMsg = "已停用"
			killNodes = affected
		}
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: doneMsg,
				Before:  before,
				After:   after,
			},
			affectedNodes: affected,
			killOnNodes:   killNodes,
		}

	case "delete":
		curEnabled := u.Enabled
		before := &batchItemSnapshot{
			Enabled: &curEnabled,
			Status:  boolStatusLabel(curEnabled),
		}
		after := &batchItemSnapshot{Status: "已删除"}
		if spec.dryRun {
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "ok",
					Message: "将永久删除用户及其套餐与凭据",
					Before:  before,
					After:   after,
				},
			}
		}
		affected, err := s.deleteUserCore(ctx, u, actor, ip, map[string]any{"batch_id": batchID})
		if err != nil {
			s.log.Error("batch delete user failed", "batch_id", batchID, "user_id", u.ID, "err", err)
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "failed",
					Code:    "internal_error",
					Message: "删除用户失败",
					Before:  before,
				},
			}
		}
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: "已删除",
				Before:  before,
				After:   after,
			},
			affectedNodes: affected,
			killOnNodes:   affected,
		}

	case "renew":
		return s.executeBatchRenew(ctx, u, spec, batchID, actor, ip, nowUnix, loc)

	case "add_traffic":
		return s.executeBatchAddTraffic(ctx, u, spec, batchID, actor, ip, nowUnix, loc)

	case "reset_usage":
		return s.executeBatchResetUsage(ctx, u, spec, batchID, actor, ip, nowUnix, loc)

	case "assign_plan":
		return s.executeBatchAssignPlan(ctx, u, spec, batchID, actor, ip, nowUnix, loc)

	case "change_plan":
		return s.executeBatchChangePlan(ctx, u, spec, batchID, actor, ip, nowUnix, loc)
	}

	return batchUserExecOutcome{
		result: batchUserResult{
			UserID:  u.ID,
			Name:    u.Name,
			Status:  "failed",
			Code:    "bad_request",
			Message: "不支持的批量动作",
		},
	}
}

func boolStatusLabel(enabled bool) string {
	if enabled {
		return "启用"
	}
	return "已停用"
}

func (s *Server) executeBatchRenew(
	ctx context.Context,
	u store.User,
	spec *parsedBatchSpec,
	batchID, actor, ip string,
	nowUnix int64,
	loc *time.Location,
) batchUserExecOutcome {
	allPlans, err := s.store.ListUserPlans(ctx, u.ID, nowUnix, loc)
	if err != nil {
		s.log.Error("batch list user plans failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "读取用户套餐失败"},
		}
	}
	matched := filterPlansByID(allPlans, spec.renew.PlanID)
	if len(matched) == 0 {
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "skipped", Code: "no_matching_plan", Message: "没有匹配的套餐"},
		}
	}
	eligible := make([]store.UserPlan, 0, len(matched))
	for _, up := range matched {
		if up.ExpiresAt == 0 {
			continue // 永久套餐跳过
		}
		eligible = append(eligible, up)
	}
	before := &batchItemSnapshot{Plans: toPlanSnapshots(matched)}
	if len(eligible) == 0 {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "skipped",
				Code:    "permanent_plan",
				Message: "永久套餐无需续期",
				Before:  before,
				After:   before,
			},
		}
	}

	// 预测变更后快照（FA-B-L10：预览阶段同步校验 2100-12-31 到期上限，与正式执行一致）
	predSnaps := make([]batchPlanSnapshot, 0, len(eligible))
	for _, cur := range eligible {
		st := cur.Status
		if st == store.PlanStatusExpired {
			st = store.PlanStatusActive
		}
		base := cur.ExpiresAt
		if base == 0 || base < nowUnix {
			base = nowUnix
		}
		nextExp, cerr := store.CalcExpiryFromBase(base, spec.renew.Days)
		if cerr != nil {
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "failed",
					Code:    "limit_exceeded",
					Message: cerr.Error(),
					Before:  &batchItemSnapshot{Plans: toPlanSnapshots(eligible)},
				},
			}
		}
		predSnaps = append(predSnaps, batchPlanSnapshot{
			ID:         cur.ID,
			PlanID:     cur.PlanID,
			PlanName:   cur.PlanName,
			Status:     st,
			ExpiresAt:  nextExp,
			QuotaBytes: cur.QuotaBytes,
			ExtraBytes: cur.ExtraBytes,
			UsedBytes:  cur.UsedBytes,
		})
	}
	beforeEligible := &batchItemSnapshot{Plans: toPlanSnapshots(eligible)}
	afterPred := &batchItemSnapshot{Plans: predSnaps}

	if spec.dryRun {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: fmt.Sprintf("将为 %d 份套餐续期 %d 天", len(eligible), spec.renew.Days),
				Before:  beforeEligible,
				After:   afterPred,
			},
		}
	}

	updated, affected, err := s.store.BatchRenewUserPlans(ctx, eligible, spec.renew.Days, nowUnix, loc)
	if err != nil {
		if errors.Is(err, store.ErrLimitExceeded) {
			return batchUserExecOutcome{
				result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "limit_exceeded", Message: "续期后到期时间超出上限（2100-12-31）", Before: beforeEligible},
			}
		}
		s.log.Error("batch renew user plans failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "续期失败", Before: beforeEligible},
		}
	}
	for _, up := range updated {
		s.auditUserPlanAction(ctx, actor, "user_plan.renew", u.ID, up.PlanName, map[string]any{
			"user_plan_id": up.ID,
			"days":         spec.renew.Days,
			"expires_at":   up.ExpiresAt,
			"status":       up.Status,
			"batch_id":     batchID,
		}, ip)
	}
	return batchUserExecOutcome{
		result: batchUserResult{
			UserID:  u.ID,
			Name:    u.Name,
			Status:  "ok",
			Message: fmt.Sprintf("已为 %d 份套餐续期 %d 天", len(updated), spec.renew.Days),
			Before:  beforeEligible,
			After:   &batchItemSnapshot{Plans: toPlanSnapshots(updated)},
		},
		alreadyBumpedNodes: affected,
		needEval:           true,
	}
}

func (s *Server) executeBatchAddTraffic(
	ctx context.Context,
	u store.User,
	spec *parsedBatchSpec,
	batchID, actor, ip string,
	nowUnix int64,
	loc *time.Location,
) batchUserExecOutcome {
	allPlans, err := s.store.ListUserPlans(ctx, u.ID, nowUnix, loc)
	if err != nil {
		s.log.Error("batch list user plans failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "读取用户套餐失败"},
		}
	}
	matched := filterPlansByID(allPlans, spec.addTraffic.PlanID)
	if len(matched) == 0 {
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "skipped", Code: "no_matching_plan", Message: "没有匹配的套餐"},
		}
	}
	eligible := make([]store.UserPlan, 0, len(matched))
	for _, up := range matched {
		if up.QuotaBytes <= 0 {
			continue // 不限量套餐跳过
		}
		eligible = append(eligible, up)
	}
	before := &batchItemSnapshot{Plans: toPlanSnapshots(matched)}
	if len(eligible) == 0 {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "skipped",
				Code:    "unlimited_plan",
				Message: "不限量套餐无需加流量",
				Before:  before,
				After:   before,
			},
		}
	}
	for _, cur := range eligible {
		if err := store.CheckAddTrafficOverflow(cur, spec.addTraffic.Bytes); err != nil {
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "failed",
					Code:    "traffic_overflow",
					Message: "追加后额度超出安全上限",
					Before:  &batchItemSnapshot{Plans: toPlanSnapshots(eligible)},
				},
			}
		}
	}

	predSnaps := make([]batchPlanSnapshot, 0, len(eligible))
	for _, cur := range eligible {
		predSnaps = append(predSnaps, batchPlanSnapshot{
			ID:         cur.ID,
			PlanID:     cur.PlanID,
			PlanName:   cur.PlanName,
			Status:     cur.Status,
			ExpiresAt:  cur.ExpiresAt,
			QuotaBytes: cur.QuotaBytes,
			ExtraBytes: cur.ExtraBytes + spec.addTraffic.Bytes,
			UsedBytes:  cur.UsedBytes,
		})
	}
	beforeEligible := &batchItemSnapshot{Plans: toPlanSnapshots(eligible)}
	afterPred := &batchItemSnapshot{Plans: predSnaps}

	if spec.dryRun {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: fmt.Sprintf("将为 %d 份套餐追加流量", len(eligible)),
				Before:  beforeEligible,
				After:   afterPred,
			},
		}
	}

	updated, affected, err := s.store.BatchAddUserPlanTraffic(ctx, eligible, spec.addTraffic.Bytes, nowUnix, loc)
	if err != nil {
		code := "internal_error"
		msg := "加流量失败"
		if errors.Is(err, store.ErrTrafficOverflow) {
			code = "traffic_overflow"
			msg = "追加后额度超出安全上限"
		} else {
			s.log.Error("batch add traffic failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		}
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: code, Message: msg, Before: beforeEligible},
		}
	}
	for _, up := range updated {
		s.auditUserPlanAction(ctx, actor, "user_plan.add_traffic", u.ID, up.PlanName, map[string]any{
			"user_plan_id": up.ID,
			"added_bytes":  spec.addTraffic.Bytes,
			"extra_bytes":  up.ExtraBytes,
			"status":       up.Status,
			"batch_id":     batchID,
		}, ip)
	}
	return batchUserExecOutcome{
		result: batchUserResult{
			UserID:  u.ID,
			Name:    u.Name,
			Status:  "ok",
			Message: fmt.Sprintf("已为 %d 份套餐追加流量", len(updated)),
			Before:  beforeEligible,
			After:   &batchItemSnapshot{Plans: toPlanSnapshots(updated)},
		},
		alreadyBumpedNodes: affected,
		needEval:           true,
	}
}

func (s *Server) executeBatchResetUsage(
	ctx context.Context,
	u store.User,
	spec *parsedBatchSpec,
	batchID, actor, ip string,
	nowUnix int64,
	loc *time.Location,
) batchUserExecOutcome {
	allPlans, err := s.store.ListUserPlans(ctx, u.ID, nowUnix, loc)
	if err != nil {
		s.log.Error("batch list user plans failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "读取用户套餐失败"},
		}
	}
	matched := filterPlansByID(allPlans, spec.resetUsage.PlanID)
	if len(matched) == 0 {
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "skipped", Code: "no_matching_plan", Message: "没有匹配的套餐"},
		}
	}
	before := &batchItemSnapshot{Plans: toPlanSnapshots(matched)}
	predSnaps := make([]batchPlanSnapshot, 0, len(matched))
	for _, cur := range matched {
		predSnaps = append(predSnaps, batchPlanSnapshot{
			ID:         cur.ID,
			PlanID:     cur.PlanID,
			PlanName:   cur.PlanName,
			Status:     cur.Status,
			ExpiresAt:  cur.ExpiresAt,
			QuotaBytes: cur.QuotaBytes,
			ExtraBytes: cur.ExtraBytes,
			UsedBytes:  0,
		})
	}
	afterPred := &batchItemSnapshot{Plans: predSnaps}

	if spec.dryRun {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: fmt.Sprintf("将重置 %d 份套餐本周期已用流量", len(matched)),
				Before:  before,
				After:   afterPred,
			},
		}
	}

	updated, affected, err := s.store.BatchResetUserPlanUsage(ctx, matched, nowUnix, loc)
	if err != nil {
		s.log.Error("batch reset usage failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "重置用量失败", Before: before},
		}
	}
	for _, up := range updated {
		s.auditUserPlanAction(ctx, actor, "user_plan.reset_usage", u.ID, up.PlanName, map[string]any{
			"user_plan_id": up.ID,
			"status":       up.Status,
			"batch_id":     batchID,
		}, ip)
	}
	return batchUserExecOutcome{
		result: batchUserResult{
			UserID:  u.ID,
			Name:    u.Name,
			Status:  "ok",
			Message: fmt.Sprintf("已重置 %d 份套餐用量", len(updated)),
			Before:  before,
			After:   &batchItemSnapshot{Plans: toPlanSnapshots(updated)},
		},
		alreadyBumpedNodes: affected,
		needEval:           true,
	}
}

func (s *Server) executeBatchAssignPlan(
	ctx context.Context,
	u store.User,
	spec *parsedBatchSpec,
	batchID, actor, ip string,
	nowUnix int64,
	loc *time.Location,
) batchUserExecOutcome {
	allPlans, err := s.store.ListUserPlans(ctx, u.ID, nowUnix, loc)
	if err != nil {
		s.log.Error("batch list user plans failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "读取用户套餐失败"},
		}
	}
	before := &batchItemSnapshot{Plans: toPlanSnapshots(allPlans)}
	if !spec.assignPlan.AllowDuplicate {
		for _, up := range allPlans {
			if up.PlanID == spec.assignPlan.PlanID {
				return batchUserExecOutcome{
					result: batchUserResult{
						UserID:  u.ID,
						Name:    u.Name,
						Status:  "skipped",
						Code:    "duplicate_plan",
						Message: fmt.Sprintf("已持有套餐「%s」", spec.targetPlan.Name),
						Before:  before,
						After:   before,
					},
				}
			}
		}
	}

	var predExpires int64
	var reqExpires *int64
	var reqDays *int
	switch spec.assignPlan.Expires {
	case "permanent":
		z := int64(0)
		reqExpires = &z
		predExpires = 0
	case "days":
		d := spec.assignPlan.Days
		reqDays = &d
		predExpires = nowUnix + int64(d)*86400
	default: // template
		if spec.targetPlan.DurationDays > 0 {
			predExpires = nowUnix + int64(spec.targetPlan.DurationDays)*86400
		}
	}

	predPlan := batchPlanSnapshot{
		PlanID:     spec.targetPlan.ID,
		PlanName:   spec.targetPlan.Name,
		Status:     store.PlanStatusActive,
		ExpiresAt:  predExpires,
		QuotaBytes: spec.targetPlan.QuotaBytes,
	}
	afterPred := &batchItemSnapshot{
		Plans: append(toPlanSnapshots(allPlans), predPlan),
	}

	if spec.dryRun {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: fmt.Sprintf("将开通套餐「%s」", spec.targetPlan.Name),
				Before:  before,
				After:   afterPred,
			},
		}
	}

	created, affected, err := s.store.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID:       u.ID,
		PlanID:       spec.assignPlan.PlanID,
		StartsAt:     nowUnix,
		ExpiresAt:    reqExpires,
		DurationDays: reqDays,
		Priority:     spec.assignPlan.Priority,
		Note:         spec.assignPlan.Note,
	}, loc)
	if err != nil {
		s.log.Error("batch assign plan failed", "batch_id", batchID, "user_id", u.ID, "plan_id", spec.assignPlan.PlanID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "开通套餐失败", Before: before},
		}
	}
	s.auditUserPlanAction(ctx, actor, "user_plan.create", u.ID, created.PlanName, map[string]any{
		"user_plan_id": created.ID,
		"user_id":      u.ID,
		"plan_id":      created.PlanID,
		"expires_at":   created.ExpiresAt,
		"priority":     created.Priority,
		"batch_id":     batchID,
	}, ip)
	return batchUserExecOutcome{
		result: batchUserResult{
			UserID:  u.ID,
			Name:    u.Name,
			Status:  "ok",
			Message: fmt.Sprintf("已开通套餐「%s」", created.PlanName),
			Before:  before,
			After:   &batchItemSnapshot{Plans: append(toPlanSnapshots(allPlans), toPlanSnapshots([]store.UserPlan{created})...)},
		},
		alreadyBumpedNodes: affected,
		needEval:           true,
	}
}

func (s *Server) executeBatchChangePlan(
	ctx context.Context,
	u store.User,
	spec *parsedBatchSpec,
	batchID, actor, ip string,
	nowUnix int64,
	loc *time.Location,
) batchUserExecOutcome {
	allPlans, err := s.store.ListUserPlans(ctx, u.ID, nowUnix, loc)
	if err != nil {
		s.log.Error("batch list user plans failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "读取用户套餐失败"},
		}
	}
	before := &batchItemSnapshot{Plans: toPlanSnapshots(allPlans)}
	var matchedFrom []store.UserPlan
	for _, up := range allPlans {
		if up.PlanID == spec.changePlan.toPlanID {
			return batchUserExecOutcome{
				result: batchUserResult{
					UserID:  u.ID,
					Name:    u.Name,
					Status:  "skipped",
					Code:    "already_has_target_plan",
					Message: fmt.Sprintf("已持有目标套餐「%s」", spec.targetPlan.Name),
					Before:  before,
					After:   before,
				},
			}
		}
		if up.PlanID == spec.changePlan.fromPlanID {
			matchedFrom = append(matchedFrom, up)
		}
	}
	if len(matchedFrom) == 0 {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "skipped",
				Code:    "no_matching_plan",
				Message: fmt.Sprintf("未持有原套餐「%s」", spec.fromPlan.Name),
				Before:  before,
				After:   before,
			},
		}
	}

	beforeFrom := &batchItemSnapshot{Plans: toPlanSnapshots(matchedFrom)}
	predExpires, expErr := store.CalcChangedPlanExpiry(matchedFrom, spec.targetPlan, spec.changePlan.keepExpiry, nowUnix)
	if expErr != nil {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "failed",
				Code:    "limit_exceeded",
				Message: "目标套餐到期时间超出上限（2100-12-31）",
				Before:  beforeFrom,
			},
		}
	}
	predStatus := store.PlanStatusActive
	if predExpires > 0 && nowUnix >= predExpires {
		predStatus = store.PlanStatusExpired
	}
	predNew := batchPlanSnapshot{
		PlanID:     spec.targetPlan.ID,
		PlanName:   spec.targetPlan.Name,
		Status:     predStatus,
		ExpiresAt:  predExpires,
		QuotaBytes: spec.targetPlan.QuotaBytes,
		UsedBytes:  0,
	}
	afterPred := &batchItemSnapshot{
		Plans: []batchPlanSnapshot{predNew},
		Note:  "用量将从 0 重新计算",
	}

	if spec.dryRun {
		return batchUserExecOutcome{
			result: batchUserResult{
				UserID:  u.ID,
				Name:    u.Name,
				Status:  "ok",
				Message: fmt.Sprintf("将替换 %d 份「%s」为「%s」（用量从 0 开始）", len(matchedFrom), spec.fromPlan.Name, spec.targetPlan.Name),
				Before:  beforeFrom,
				After:   afterPred,
			},
		}
	}

	created, affected, err := s.store.ChangeUserPlans(ctx, u.ID, matchedFrom, spec.targetPlan, spec.changePlan.keepExpiry, nowUnix, loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return batchUserExecOutcome{
				result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "skipped", Code: "plan_not_found", Message: "原套餐已不存在，跳过更换", Before: beforeFrom},
			}
		}
		if errors.Is(err, store.ErrUserPlanConflict) {
			return batchUserExecOutcome{
				result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "skipped", Code: "already_assigned", Message: "用户已拥有目标套餐，跳过更换", Before: beforeFrom},
			}
		}
		if errors.Is(err, store.ErrLimitExceeded) || errors.Is(err, store.ErrInvalidUserPlan) {
			return batchUserExecOutcome{
				result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "limit_exceeded", Message: "目标套餐到期时间超出上限（2100-12-31）", Before: beforeFrom},
			}
		}
		s.log.Error("batch change plan failed", "batch_id", batchID, "user_id", u.ID, "err", err)
		return batchUserExecOutcome{
			result: batchUserResult{UserID: u.ID, Name: u.Name, Status: "failed", Code: "internal_error", Message: "更换套餐失败", Before: beforeFrom},
		}
	}
	for _, oldUp := range matchedFrom {
		s.auditUserPlanAction(ctx, actor, "user_plan.delete", u.ID, oldUp.PlanName, map[string]any{
			"user_plan_id": oldUp.ID,
			"user_id":      u.ID,
			"plan_id":      oldUp.PlanID,
			"batch_id":     batchID,
		}, ip)
	}
	s.auditUserPlanAction(ctx, actor, "user_plan.create", u.ID, created.PlanName, map[string]any{
		"user_plan_id": created.ID,
		"user_id":      u.ID,
		"plan_id":      created.PlanID,
		"expires_at":   created.ExpiresAt,
		"priority":     created.Priority,
		"batch_id":     batchID,
	}, ip)
	return batchUserExecOutcome{
		result: batchUserResult{
			UserID:  u.ID,
			Name:    u.Name,
			Status:  "ok",
			Message: fmt.Sprintf("已更换为「%s」（用量从 0 开始）", created.PlanName),
			Before:  beforeFrom,
			After:   &batchItemSnapshot{Plans: toPlanSnapshots([]store.UserPlan{created}), Note: "用量从 0 开始"},
		},
		alreadyBumpedNodes: affected,
		needEval:           true,
	}
}

// ---------- HTTP Handler ----------

func (s *Server) writeBatchIdempotencyHit(w http.ResponseWriter, r *http.Request, existing *store.UserBatchRequest, fingerprint string) {
	if existing.Status == store.BatchReqStatusInProgress {
		writeError(w, http.StatusConflict, "batch_in_progress", "相同 request_id 的批量任务正在执行中，请稍候重试")
		return
	}
	if existing.Status == store.BatchReqStatusUnknown {
		writeError(w, http.StatusConflict, "batch_result_unknown", "该批量请求执行中途发生异常，结果未知，请先刷新核对后再操作")
		return
	}
	if existing.Fingerprint != fingerprint {
		writeError(w, http.StatusConflict, "idempotency_conflict", "相同的 request_id 不能用于不同参数的批量请求")
		return
	}
	var cached batchUsersResponse
	if err := json.Unmarshal([]byte(existing.ResponseJSON), &cached); err != nil {
		s.log.Error("unmarshal persisted batch response failed", "request_id", existing.RequestID, "err", err)
		writeError(w, http.StatusConflict, "batch_result_unknown", "该批量请求已持久化结果损坏，请先刷新核对后再操作")
		return
	}
	writeJSON(w, http.StatusOK, cached)
}

func (s *Server) handleBatchUsers(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req batchUsersRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式错误或包含未知字段")
		return
	}
	spec, err := parseBatchRequestBasic(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	mgr := s.userBatch
	if mgr == nil {
		mgr = newUserBatchManager()
		s.userBatch = mgr
	}

	// 1. 预览模式：不占幂等表、不抢执行锁、不写库不下发不审计
	if spec.dryRun {
		if err := s.resolveBatchRequestPlans(r.Context(), spec); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		loc := s.store.LoadTimezone(r.Context())
		nowUnix := store.Now()
		resp := batchUsersResponse{
			BatchID: "dry-run",
			Results: make([]batchUserResult, 0, len(spec.userIDs)),
		}
		for _, uid := range spec.userIDs {
			out := s.executeBatchForUser(r.Context(), uid, spec, "dry-run", admin.Username, clientIPString(r), nowUnix, loc)
			resp.Results = append(resp.Results, out.result)
			switch out.result.Status {
			case "ok":
				resp.Summary.OK++
			case "skipped":
				resp.Summary.Skipped++
			default:
				resp.Summary.Failed++
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// 2. 维护屏障检查（H04/R2-06）：记录鉴权/入口代次；模板解析与幂等占位统一放入执行锁内完成。
	nowTime := mgr.now()
	nowUnix := nowTime.Unix()
	ttlSec := int64(batchIdempotencyTTL.Seconds())
	maxCap := mgr.maxCap
	if maxCap <= 0 {
		maxCap = batchIdempotencyMaxCap
	}
	authDBGen, hasAuthGen := authDBGenFromContext(r.Context())
	if !hasAuthGen {
		authDBGen = s.store.RestoreGeneration()
	}
	mgr.cacheMu.Lock()
	if mgr.maintaining {
		mgr.cacheMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "数据库正在恢复维护中，暂不可执行批量操作，请稍后重试")
		return
	}
	mgr.cacheMu.Unlock()

	// R2-19：只读查结果模式只查询持久化幂等凭据，绝不把不存在或已过期的凭据自动升级成新写操作。
	if spec.lookupOnly {
		existing, err := s.store.GetUserBatchRequest(r.Context(), spec.requestID, nowUnix)
		if err != nil {
			s.serverError(w, r, "handleBatchUsers", err)
			return
		}
		if existing != nil {
			s.writeBatchIdempotencyHit(w, r, existing, spec.fingerprint)
			return
		}
		writeError(w, http.StatusGone, "batch_request_expired", "该请求 ID 的幂等凭据不存在或已过期，无法自动确认原操作是否已执行，请刷新用户列表人工核账后再决定是否重新发起")
		return
	}

	if mgr.beforeExecLockHook != nil {
		mgr.beforeExecLockHook()
	}

	// 3. 全局单并发锁：同一时刻只允许一个批量任务执行（若并发重入的是同 request_id 则复查返回 batch_in_progress）
	if !mgr.execMu.TryLock() {
		mgr.cacheMu.Lock()
		inMaint := mgr.maintaining
		mgr.cacheMu.Unlock()
		if inMaint {
			writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "数据库正在恢复维护中，暂不可执行批量操作，请稍后重试")
			return
		}
		if dup, derr := s.store.GetUserBatchRequest(r.Context(), spec.requestID, mgr.now().Unix()); derr == nil && dup != nil {
			s.writeBatchIdempotencyHit(w, r, dup, spec.fingerprint)
			return
		}
		writeError(w, http.StatusConflict, "batch_busy", "已有另一个批量操作正在执行中，请等待完成后重试")
		return
	}

	// 获取执行锁后再次确认未进入维护屏障并核对数据库代次（H04/R2-06）：
	// 若数据库代次与鉴权时不一致，必须重新鉴权，绝不把旧身份用于新库。
	mgr.cacheMu.Lock()
	if mgr.maintaining {
		mgr.cacheMu.Unlock()
		mgr.execMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "数据库正在恢复维护中，暂不可执行批量操作，请稍后重试")
		return
	}
	entryCacheGen := mgr.cacheGen
	mgr.cacheMu.Unlock()
	dbGen := s.store.RestoreGeneration()
	if dbGen != authDBGen {
		cookie, cerr := r.Cookie(auth.SessionCookieName)
		if cerr != nil || cookie.Value == "" || s.auth == nil {
			mgr.execMu.Unlock()
			writeError(w, http.StatusUnauthorized, "unauthorized", "database restored during request, please sign in again")
			return
		}
		reAdmin, _, aerr := s.auth.Authenticate(r.Context(), cookie.Value)
		if aerr != nil {
			mgr.execMu.Unlock()
			if errors.Is(aerr, auth.ErrUnauthorized) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.serverError(w, r, "handleBatchUsers", aerr)
			return
		}
		admin = reAdmin
	}

	// 持久化幂等先查（M11）与套餐模板解析（R2-06）均在执行锁内完成，避免旧库模板作用于新库。
	existing, err := s.store.GetUserBatchRequest(r.Context(), spec.requestID, nowUnix)
	if err != nil {
		mgr.execMu.Unlock()
		s.serverError(w, r, "handleBatchUsers", err)
		return
	}
	if existing != nil {
		mgr.execMu.Unlock()
		s.writeBatchIdempotencyHit(w, r, existing, spec.fingerprint)
		return
	}

	if err := s.resolveBatchRequestPlans(r.Context(), spec); err != nil {
		mgr.execMu.Unlock()
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// 4. 在数据库事务内原子占位（先查现有键 -> 清理过期 -> 校验容量 -> 写 in_progress）；无法保证幂等时拒收
	claimedExisting, claimed, err := s.store.ClaimUserBatchRequest(r.Context(), spec.requestID, spec.fingerprint, nowUnix, ttlSec, maxCap)
	if err != nil {
		mgr.execMu.Unlock()
		if errors.Is(err, store.ErrBatchIdempotencyCapacity) {
			writeError(w, http.StatusServiceUnavailable, "idempotency_capacity_exceeded", "批量操作幂等记录已满，暂无法保证幂等性，请稍后重试")
			return
		}
		s.serverError(w, r, "handleBatchUsers", err)
		return
	}
	if !claimed && claimedExisting != nil {
		mgr.execMu.Unlock()
		s.writeBatchIdempotencyHit(w, r, claimedExisting, spec.fingerprint)
		return
	}

	completed := false
	defer func() {
		if !completed {
			// H04：仅当数据库代次与缓存代次未变化时才允许写回，禁止旧代次写回新库。
			if s.store.RestoreGeneration() == dbGen && mgr.currentCacheGen() == entryCacheGen {
				markCtx, markCancel := context.WithTimeout(context.Background(), 5*time.Second)
				if merr := s.store.MarkUserBatchRequestUnknown(markCtx, spec.requestID, mgr.now().Unix(), ttlSec); merr != nil {
					s.log.Error("mark batch request unknown failed", "request_id", spec.requestID, "err", merr)
				}
				markCancel()
			}
		}
		mgr.execMu.Unlock()
	}()

	// 5. 浏览器断开不中断执行，设置 2 分钟上限
	timeout := mgr.execTimeout
	if timeout <= 0 {
		timeout = batchExecTimeout
	}
	execCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()

	batchID := newBatchID()
	ip := clientIPString(r)
	loc := s.store.LoadTimezone(execCtx)
	execNowUnix := store.Now()

	resp := batchUsersResponse{
		BatchID: batchID,
		Results: make([]batchUserResult, 0, len(spec.userIDs)),
	}
	needsBumpSet := make(map[int64]struct{})
	var needsBumpNodes []int64
	bumpedSet := make(map[int64]struct{})
	var bumpedNodes []int64
	var evalUserIDs []int64
	killMap := make(map[int64][]int64)

	for _, uid := range spec.userIDs {
		if execCtx.Err() != nil {
			resp.Results = append(resp.Results, batchUserResult{
				UserID:  uid,
				Status:  "failed",
				Code:    "timeout",
				Message: "批量执行超时，未处理",
			})
			resp.Summary.Failed++
			continue
		}
		out := s.executeBatchForUser(execCtx, uid, spec, batchID, admin.Username, ip, execNowUnix, loc)
		resp.Results = append(resp.Results, out.result)
		switch out.result.Status {
		case "ok":
			resp.Summary.OK++
			for _, nid := range out.affectedNodes {
				if _, seen := needsBumpSet[nid]; !seen {
					needsBumpSet[nid] = struct{}{}
					needsBumpNodes = append(needsBumpNodes, nid)
				}
			}
			for _, nid := range out.alreadyBumpedNodes {
				if _, seen := bumpedSet[nid]; !seen {
					bumpedSet[nid] = struct{}{}
					bumpedNodes = append(bumpedNodes, nid)
				}
			}
			if out.needEval {
				evalUserIDs = append(evalUserIDs, uid)
			}
			if len(out.killOnNodes) > 0 {
				killMap[uid] = out.killOnNodes
			}
		case "skipped":
			resp.Summary.Skipped++
		default:
			resp.Summary.Failed++
		}
	}

	// 6. 合并 EvaluateUsers（一次传全部受影响用户）与节点变更通知（N21：区分仍需 bump 与已在事务内 bump，避免重复 bump）
	postCtx, postCancel := context.WithTimeout(context.WithoutCancel(execCtx), 15*time.Second)
	defer postCancel()
	if len(evalUserIDs) > 0 && s.plans != nil {
		s.plans.EvaluateUsers(postCtx, evalUserIDs)
	}
	if len(needsBumpNodes) > 0 {
		s.applyChange(postCtx, needsBumpNodes...)
	}
	if len(bumpedNodes) > 0 {
		onlyNotify := make([]int64, 0, len(bumpedNodes))
		for _, nid := range bumpedNodes {
			if _, alsoBumped := needsBumpSet[nid]; !alsoBumped {
				onlyNotify = append(onlyNotify, nid)
			}
		}
		if len(onlyNotify) > 0 {
			s.notifyBumpedNodes(postCtx, onlyNotify...)
		}
	}
	s.schedulePlanAccessRulesPush()
	for uid, nids := range killMap {
		s.killUserConnsOnNodes(uid, nids)
	}

	// 7. 汇总审计日志（user.batch）
	s.audit(postCtx, admin.Username, "user.batch", spec.action, map[string]any{
		"batch_id": batchID,
		"action":   spec.action,
		"total":    len(spec.userIDs),
		"ok":       resp.Summary.OK,
		"skipped":  resp.Summary.Skipped,
		"failed":   resp.Summary.Failed,
	}, ip)

	// 8. 持久化幂等完成结果（H04：带数据库代次与缓存代次校验，禁止旧代次写回新库）
	finishTime := mgr.now()
	if s.store.RestoreGeneration() == dbGen && mgr.currentCacheGen() == entryCacheGen {
		respBytes, merr := json.Marshal(resp)
		if merr != nil {
			s.log.Error("marshal batch response failed", "request_id", spec.requestID, "err", merr)
		} else if cerr := s.store.CompleteUserBatchRequest(postCtx, spec.requestID, string(respBytes), finishTime.Unix(), ttlSec); cerr != nil {
			s.log.Error("persist completed batch response failed", "request_id", spec.requestID, "err", cerr)
		} else {
			completed = true
		}
	} else {
		// 数据库已恢复切换：不写回新库，同时标记 completed 避免 defer 写 unknown
		completed = true
	}

	writeJSON(w, http.StatusOK, resp)
}
