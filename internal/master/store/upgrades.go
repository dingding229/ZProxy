package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"zproxy/internal/logx"
)

const (
	UpgradeStatePending     = "pending"
	UpgradeStateDownloading = "downloading"
	UpgradeStateSwitching   = "switching"
	UpgradeStateConnected   = "connected"
	UpgradeStateReady       = "ready"
	UpgradeStateInstalled   = "installed"
	UpgradeStateSucceeded   = "succeeded"
	UpgradeStateFailed      = "failed"
	UpgradeStateRolledBack  = "rolled_back"
)

// ErrUpgradeInProgress 表示节点已存在处于活跃槽（含 installed 观察期）的升级任务（R5-08）。
var ErrUpgradeInProgress = errors.New("store: node already has an active upgrade in progress")

type AgentUpgrade struct {
	ID             int64  `json:"id"`
	NodeID         int64  `json:"node_id"`
	TargetVersion  string `json:"target_version"`
	State          string `json:"state"`
	Message        string `json:"message"`
	StartedAt      int64  `json:"started_at"`
	FinishedAt     int64  `json:"finished_at"`
	TaskUID        string `json:"task_uid,omitempty"`
	DBInstanceID   string `json:"db_instance_id,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	Generation     string `json:"generation,omitempty"`
	ConflictNote   string `json:"conflict_note,omitempty"`
}

func (s *Store) CreateAgentUpgrade(ctx context.Context, nodeID int64, targetVersion, state, message string) (AgentUpgrade, error) {
	return s.CreateAgentUpgradeForInstance(ctx, "", nodeID, targetVersion, state, message)
}

// CreateAgentUpgradeWithFinished 插入升级记录，finished=true 时立即记录 finished_at（FA-J-04 / R5-18）。
func (s *Store) CreateAgentUpgradeWithFinished(ctx context.Context, nodeID int64, targetVersion, state, message string, finished bool) (AgentUpgrade, error) {
	message = logx.SanitizeError("", message, 512)
	now := Now()
	var finishedAt int64
	if finished {
		finishedAt = now
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO agent_upgrades (node_id, target_version, state, message, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		nodeID, targetVersion, state, message, now, finishedAt,
	)
	if err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: create agent upgrade: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: create agent upgrade id: %w", err)
	}
	return AgentUpgrade{
		ID:            id,
		NodeID:        nodeID,
		TargetVersion: targetVersion,
		State:         state,
		Message:       message,
		StartedAt:     now,
		FinishedAt:    finishedAt,
	}, nil
}

// CreateAgentUpgradeForInstance 在写事务内校验 db_instance_id 后再插入升级记录（N07）。
func (s *Store) CreateAgentUpgradeForInstance(ctx context.Context, expectedDBInstanceID string, nodeID int64, targetVersion, state, message string) (AgentUpgrade, error) {
	return s.CreateAgentUpgradeWithBindingForInstance(ctx, expectedDBInstanceID, nodeID, targetVersion, state, message, "", "", "")
}

// CreateAgentUpgradeWithBindingForInstance 在写事务内校验 db_instance_id 后插入绑定唯一任务身份的升级记录（H11）。
func (s *Store) CreateAgentUpgradeWithBindingForInstance(
	ctx context.Context,
	expectedDBInstanceID string,
	nodeID int64,
	targetVersion, state, message string,
	taskUID, dbInstanceID, expectedSHA256 string,
) (AgentUpgrade, error) {
	message = logx.SanitizeError("", message, 512)
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: begin create agent upgrade: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return AgentUpgrade{}, err
	}
	// R5-08：节点级活跃任务槽（含 installed 观察期）在事务内互斥预留，防止并发派发或观察期内覆盖 .prev。
	if !isUpgradeTerminalStateStore(state) {
		existing, aerr := scanAgentUpgrade(tx.QueryRowContext(ctx,
			`SELECT `+agentUpgradeColumns+`
			   FROM agent_upgrades a
			  WHERE a.node_id = ?
			    AND a.state IN (?, ?, ?, ?, ?, ?)
			  ORDER BY a.id DESC
			  LIMIT 1`,
			nodeID,
			UpgradeStatePending, UpgradeStateDownloading, UpgradeStateSwitching,
			UpgradeStateConnected, UpgradeStateReady, UpgradeStateInstalled,
		).Scan)
		if aerr == nil {
			return existing, fmt.Errorf("%w (id=%d, state=%s)", ErrUpgradeInProgress, existing.ID, existing.State)
		}
		if !errors.Is(aerr, sql.ErrNoRows) {
			return AgentUpgrade{}, fmt.Errorf("store: check active upgrade slot for node %d: %w", nodeID, aerr)
		}
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO agent_upgrades (node_id, target_version, state, message, started_at, finished_at, task_uid, db_instance_id, expected_sha256)
		 VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		nodeID, targetVersion, state, message, now, taskUID, dbInstanceID, expectedSHA256,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") && strings.Contains(err.Error(), "agent_upgrades") {
			return AgentUpgrade{}, fmt.Errorf("%w: %v", ErrUpgradeInProgress, err)
		}
		return AgentUpgrade{}, fmt.Errorf("store: create agent upgrade: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: create agent upgrade id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: commit create agent upgrade: %w", err)
	}
	return AgentUpgrade{
		ID:             id,
		NodeID:         nodeID,
		TargetVersion:  targetVersion,
		State:          state,
		Message:        message,
		StartedAt:      now,
		TaskUID:        taskUID,
		DBInstanceID:   dbInstanceID,
		ExpectedSHA256: expectedSHA256,
	}, nil
}

func (s *Store) UpdateAgentUpgradeState(ctx context.Context, id int64, state, message string, finished bool) error {
	return s.UpdateAgentUpgradeStateForInstance(ctx, "", id, state, message, finished)
}

// UpdateAgentUpgradeStateForInstance 在写事务内校验 db_instance_id 后再更新升级状态（N07）。
func (s *Store) UpdateAgentUpgradeStateForInstance(ctx context.Context, expectedDBInstanceID string, id int64, state, message string, finished bool) error {
	message = logx.SanitizeError("", message, 512)
	var finishedAt int64
	if finished {
		finishedAt = Now()
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin update agent upgrade %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE agent_upgrades
		    SET state = ?, message = ?, finished_at = CASE WHEN ? > 0 THEN ? ELSE finished_at END
		  WHERE id = ?`,
		state, message, finishedAt, finishedAt, id,
	)
	if err != nil {
		return fmt.Errorf("store: update agent upgrade %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit update agent upgrade %d: %w", id, err)
	}
	return nil
}

// UpdateAgentUpgradeMessageIfInStates 仅当记录仍处于 allowedStates（非终态且未进入 installed 及之后）时更新 message（FA-J-02）。
// 返回是否实际更新了记录，绝不覆盖已安装或已进入终态的升级任务。
func (s *Store) UpdateAgentUpgradeMessageIfInStates(ctx context.Context, expectedDBInstanceID string, id int64, allowedStates []string, message string) (bool, error) {
	if len(allowedStates) == 0 {
		return false, nil
	}
	message = logx.SanitizeError("", message, 512)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin conditional update agent upgrade %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return false, err
	}
	placeholders := make([]string, len(allowedStates))
	args := make([]any, 0, len(allowedStates)+2)
	args = append(args, message, id)
	for i, st := range allowedStates {
		placeholders[i] = "?"
		args = append(args, st)
	}
	query := `UPDATE agent_upgrades SET message = ? WHERE id = ? AND state IN (` + strings.Join(placeholders, ",") + `)`
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return false, fmt.Errorf("store: conditional update agent upgrade %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit conditional update agent upgrade %d: %w", id, err)
	}
	return n > 0, nil
}

const agentUpgradeColumns = `a.id, a.node_id, a.target_version, a.state, a.message, a.started_at, a.finished_at, a.task_uid, a.db_instance_id, a.expected_sha256, a.generation, a.conflict_note`

func scanAgentUpgrade(scan func(dest ...any) error) (AgentUpgrade, error) {
	var u AgentUpgrade
	if err := scan(
		&u.ID, &u.NodeID, &u.TargetVersion, &u.State, &u.Message, &u.StartedAt, &u.FinishedAt,
		&u.TaskUID, &u.DBInstanceID, &u.ExpectedSHA256, &u.Generation, &u.ConflictNote,
	); err != nil {
		return AgentUpgrade{}, err
	}
	return u, nil
}

// UpgradeTransitionStatus 表示单事务条件状态迁移的结果（H11）。
type UpgradeTransitionStatus string

const (
	UpgradeTransitionApplied                UpgradeTransitionStatus = "applied"
	UpgradeTransitionIdempotentSameTerminal UpgradeTransitionStatus = "idempotent_same_terminal"
	UpgradeTransitionConflict               UpgradeTransitionStatus = "conflict"
	UpgradeTransitionNonAdvancing           UpgradeTransitionStatus = "non_advancing"
	UpgradeTransitionRejected               UpgradeTransitionStatus = "rejected"
	UpgradeTransitionNotFound               UpgradeTransitionStatus = "not_found"
	UpgradeTransitionZeroRows               UpgradeTransitionStatus = "zero_rows"
)

// UpgradeTransitionInput 描述一次升级状态推进/终态上报的绑定与条件校验输入（H11）。
type UpgradeTransitionInput struct {
	UpgradeID       int64
	TaskUID         string
	DBInstanceID    string
	NodeID          int64
	Version         string
	Phase           string
	TargetState     string
	Message         string
	Finished        bool
	BinarySHA256    string
	Generation      string
	AllowLegacyNoID bool   // 仅限未声明 upgrade.v2 能力的旧 Agent 允许 UpgradeID==0
	CurrentDBInstID string // 当前主控数据库实例标识
}

// ManualCancelMessagePrefix 标识由管理员通过取消接口手动释放槽位的升级记录（R6-03），
// 使随后迟到的合法终态结果在写入 conflict_note 留痕后仍可安全回复 ACK 停止 Agent 无限重发。
const ManualCancelMessagePrefix = "[manual_cancel] "

// UpgradeTransitionResult 是 TransitionAgentUpgradeStateTx 的结构化结果。
type UpgradeTransitionResult struct {
	Status           UpgradeTransitionStatus
	Record           AgentUpgrade
	RejectReason     string
	ConflictAllowAck bool // R6-03: 手动释放槽位后的迟到终态，留痕后允许回复 ACK 停止重发
}

// upgradeTransitionBeforeUpdateHook 仅供单测模拟条件 UPDATE 命中 0 行（并发修改或行被删）。
var upgradeTransitionBeforeUpdateHook func(tx *sql.Tx, id int64)

// SetUpgradeTransitionBeforeUpdateHookForTest 注册单测钩子，返回恢复函数。
func SetUpgradeTransitionBeforeUpdateHookForTest(fn func(tx *sql.Tx, id int64)) func() {
	prev := upgradeTransitionBeforeUpdateHook
	upgradeTransitionBeforeUpdateHook = fn
	return func() { upgradeTransitionBeforeUpdateHook = prev }
}

func isUpgradeTerminalStateStore(state string) bool {
	return state == UpgradeStateSucceeded ||
		state == UpgradeStateFailed ||
		state == UpgradeStateRolledBack
}

func upgradeProgressRankStore(state string) int {
	switch state {
	case UpgradeStatePending:
		return 1
	case UpgradeStateDownloading:
		return 2
	case UpgradeStateSwitching:
		return 3
	case UpgradeStateConnected:
		return 4
	case UpgradeStateReady:
		return 5
	case UpgradeStateInstalled:
		return 6
	case UpgradeStateSucceeded:
		return 7
	default:
		return 0
	}
}

func normalizeUpgradeVersionStore(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

// TransitionAgentUpgradeStateTx 在单个事务内完成任务归属/唯一标识/实例/摘要/代次校验与条件 UPDATE（H11 / R5-07 / R5-18）：
// - 校验 RowsAffected() > 0，命中 0 行返回 UpgradeTransitionZeroRows，调用方不得 ACK；
// - 同一终态重复回报返回 UpgradeTransitionIdempotentSameTerminal，调用方可幂等 ACK；
// - 不同终态冲突写入脱敏 conflict_note 留痕并返回 UpgradeTransitionConflict，调用方不得 ACK；
// - 未找到任务记录返回 UpgradeTransitionNotFound，由调用方按 ERROR 日志留痕且不静默 ACK。
func (s *Store) TransitionAgentUpgradeStateTx(ctx context.Context, in UpgradeTransitionInput) (UpgradeTransitionResult, error) {
	// R5-18：升级事务入口统一脱敏与 UTF-8 限长
	in.Message = logx.SanitizeError("", in.Message, 512)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UpgradeTransitionResult{}, fmt.Errorf("store: begin upgrade transition: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if in.CurrentDBInstID != "" {
		if err := verifyDBInstanceTx(ctx, tx, in.CurrentDBInstID); err != nil {
			return UpgradeTransitionResult{}, err
		}
	}

	var rec AgentUpgrade
	if in.UpgradeID > 0 {
		rec, err = scanAgentUpgrade(tx.QueryRowContext(ctx,
			`SELECT `+agentUpgradeColumns+`
			   FROM agent_upgrades a
			  WHERE a.id = ?`,
			in.UpgradeID,
		).Scan)
		if errors.Is(err, sql.ErrNoRows) {
			reason := "unknown_task_not_found"
			if in.DBInstanceID != "" && in.CurrentDBInstID != "" && in.DBInstanceID != in.CurrentDBInstID {
				reason = "db_instance_mismatch_not_found"
			}
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionNotFound,
				RejectReason: reason,
			}, nil
		}
		if err != nil {
			return UpgradeTransitionResult{}, fmt.Errorf("store: select agent upgrade %d: %w", in.UpgradeID, err)
		}
	} else {
		// R6-01：允许零 ID 的依据改为「该节点是否存在唯一未绑定（旧版兼容）活跃任务」，
		// 而非回报会话是否声明 upgrade.v2（支持旧父 0.0.15 未传 ID → 新子声明 v2+bind 换会话上报）；
		// 强绑定任务绝不放宽，有歧义一律拒绝。
		rows, qerr := tx.QueryContext(ctx,
			`SELECT `+agentUpgradeColumns+`
			   FROM agent_upgrades a
			  WHERE a.node_id = ?
			    AND a.state IN (?, ?, ?, ?, ?, ?)
			  ORDER BY a.id DESC
			  LIMIT 2`,
			in.NodeID,
			UpgradeStatePending, UpgradeStateDownloading, UpgradeStateSwitching,
			UpgradeStateConnected, UpgradeStateReady, UpgradeStateInstalled,
		)
		if qerr != nil {
			return UpgradeTransitionResult{}, fmt.Errorf("store: select active agent upgrades for node %d: %w", in.NodeID, qerr)
		}
		var actives []AgentUpgrade
		for rows.Next() {
			u, serr := scanAgentUpgrade(rows.Scan)
			if serr != nil {
				_ = rows.Close()
				return UpgradeTransitionResult{}, fmt.Errorf("store: scan active agent upgrade for node %d: %w", in.NodeID, serr)
			}
			actives = append(actives, u)
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return UpgradeTransitionResult{}, fmt.Errorf("store: iterate active agent upgrades for node %d: %w", in.NodeID, rerr)
		}
		_ = rows.Close()

		isUnboundLegacy := func(u AgentUpgrade) bool {
			return u.TaskUID == "" && u.DBInstanceID == "" && u.ExpectedSHA256 == ""
		}

		// R6-03 / FR7-J #2：对零 ID 终态单独核对「可唯一识别的、已被管理员手动释放的历史兼容任务」，
		// 仅当其目标版本与当前冲突的强绑定任务 B 不同且节点下仅存在唯一一条匹配记录时归属该任务并留痕 ACK，
		// 绝不更新 B、不放宽强绑定，歧义时绝不猜测归属。
		findUniqueManualCanceledLegacy := func(excludeTargetVersion string) (AgentUpgrade, bool, string, error) {
			if !in.Finished {
				return AgentUpgrade{}, false, "", nil
			}
			gotVer := normalizeUpgradeVersionStore(in.Version)
			if gotVer == "" {
				return AgentUpgrade{}, false, "zero upgrade_id late terminal result missing version", nil
			}
			if excludeTargetVersion != "" && normalizeUpgradeVersionStore(excludeTargetVersion) == gotVer {
				return AgentUpgrade{}, false, "ambiguous zero upgrade_id matches bound task target version", nil
			}
			crows, cerr := tx.QueryContext(ctx,
				`SELECT `+agentUpgradeColumns+`
				   FROM agent_upgrades a
				  WHERE a.node_id = ?
				    AND a.task_uid = ''
				    AND a.db_instance_id = ''
				    AND a.expected_sha256 = ''
				    AND a.state = ?
				    AND a.message LIKE ?
				  ORDER BY a.id DESC`,
				in.NodeID, UpgradeStateFailed, ManualCancelMessagePrefix+"%",
			)
			if cerr != nil {
				return AgentUpgrade{}, false, "", fmt.Errorf("store: select manual-canceled legacy upgrades for node %d: %w", in.NodeID, cerr)
			}
			defer crows.Close()
			var matched []AgentUpgrade
			for crows.Next() {
				u, serr := scanAgentUpgrade(crows.Scan)
				if serr != nil {
					return AgentUpgrade{}, false, "", fmt.Errorf("store: scan manual-canceled legacy upgrade: %w", serr)
				}
				if normalizeUpgradeVersionStore(u.TargetVersion) == gotVer {
					matched = append(matched, u)
				}
			}
			if rerr := crows.Err(); rerr != nil {
				return AgentUpgrade{}, false, "", fmt.Errorf("store: iterate manual-canceled legacy upgrades: %w", rerr)
			}
			if len(matched) == 1 {
				return matched[0], true, "", nil
			}
			if len(matched) > 1 {
				return AgentUpgrade{}, false, "ambiguous manually-canceled legacy upgrade tasks for zero upgrade_id", nil
			}
			return AgentUpgrade{}, false, "", nil
		}

		if len(actives) > 1 {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				RejectReason: "ambiguous active upgrade tasks for zero upgrade_id",
			}, nil
		}
		if len(actives) == 1 {
			if !isUnboundLegacy(actives[0]) {
				// 当前存在强绑定活跃任务 B：仅在能唯一识别出另一版本的已手动释放旧兼容任务 A 时归属 A（留痕并 ACK），
				// 绝不更新 B 或放宽强绑定。
				if canceledLegacy, ok, reason, ferr := findUniqueManualCanceledLegacy(actives[0].TargetVersion); ferr != nil {
					return UpgradeTransitionResult{}, ferr
				} else if ok {
					rec = canceledLegacy
				} else {
					rejectReason := "upgrade_id is required for bound upgrade task"
					if reason != "" {
						rejectReason = reason
					}
					return UpgradeTransitionResult{
						Status:       UpgradeTransitionRejected,
						RejectReason: rejectReason,
					}, nil
				}
			} else {
				if actives[0].TargetVersion != "" && strings.TrimSpace(in.Version) == "" {
					return UpgradeTransitionResult{
						Status:       UpgradeTransitionRejected,
						Record:       actives[0],
						RejectReason: "zero upgrade_id legacy result missing version",
					}, nil
				}
				rec = actives[0]
			}
		} else {
			latest, lerr := scanAgentUpgrade(tx.QueryRowContext(ctx,
				`SELECT `+agentUpgradeColumns+`
				   FROM agent_upgrades a
				  WHERE a.node_id = ?
				  ORDER BY a.id DESC
				  LIMIT 1`,
				in.NodeID,
			).Scan)
			if lerr == nil {
				if isUnboundLegacy(latest) &&
					(latest.TargetVersion == "" || (strings.TrimSpace(in.Version) != "" &&
						normalizeUpgradeVersionStore(latest.TargetVersion) == normalizeUpgradeVersionStore(in.Version))) {
					rec = latest
				} else if canceledLegacy, ok, reason, ferr := findUniqueManualCanceledLegacy(latest.TargetVersion); ferr != nil {
					return UpgradeTransitionResult{}, ferr
				} else if ok {
					rec = canceledLegacy
				} else {
					rejectReason := "upgrade_id is required when no matching legacy upgrade task exists"
					if reason != "" {
						rejectReason = reason
					}
					return UpgradeTransitionResult{
						Status:       UpgradeTransitionRejected,
						Record:       latest,
						RejectReason: rejectReason,
					}, nil
				}
			} else if errors.Is(lerr, sql.ErrNoRows) {
				if !in.AllowLegacyNoID {
					return UpgradeTransitionResult{
						Status:       UpgradeTransitionRejected,
						RejectReason: "upgrade_id is required when no active legacy upgrade task exists",
					}, nil
				}
				now := Now()
				var finishedAt int64
				if in.Finished {
					finishedAt = now
				}
				res, ierr := tx.ExecContext(ctx,
					`INSERT INTO agent_upgrades (node_id, target_version, state, message, started_at, finished_at, db_instance_id, generation)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
					in.NodeID, in.Version, in.TargetState, in.Message, now, finishedAt, in.CurrentDBInstID, in.Generation,
				)
				if ierr != nil {
					return UpgradeTransitionResult{}, fmt.Errorf("store: insert legacy agent upgrade: %w", ierr)
				}
				id, ierr := res.LastInsertId()
				if ierr != nil {
					return UpgradeTransitionResult{}, fmt.Errorf("store: insert legacy agent upgrade id: %w", ierr)
				}
				if cerr := tx.Commit(); cerr != nil {
					return UpgradeTransitionResult{}, fmt.Errorf("store: commit legacy agent upgrade: %w", cerr)
				}
				return UpgradeTransitionResult{
					Status: UpgradeTransitionApplied,
					Record: AgentUpgrade{
						ID:            id,
						NodeID:        in.NodeID,
						TargetVersion: in.Version,
						State:         in.TargetState,
						Message:       in.Message,
						StartedAt:     now,
						FinishedAt:    finishedAt,
						DBInstanceID:  in.CurrentDBInstID,
						Generation:    in.Generation,
					},
				}, nil
			} else {
				return UpgradeTransitionResult{}, fmt.Errorf("store: select latest agent upgrade for node %d: %w", in.NodeID, lerr)
			}
		}
	}

	if rec.NodeID != in.NodeID {
		return UpgradeTransitionResult{
			Status:       UpgradeTransitionRejected,
			Record:       rec,
			RejectReason: fmt.Sprintf("node_id mismatch: got %d want %d", in.NodeID, rec.NodeID),
		}, nil
	}
	// H11：校验不可重用任务标识 task_uid（防止数据库恢复后自增 ID 重用误更新新任务）
	if rec.TaskUID != "" {
		if strings.TrimSpace(in.TaskUID) == "" || strings.TrimSpace(in.TaskUID) != rec.TaskUID {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("task_uid mismatch: got %q want %q", in.TaskUID, rec.TaskUID),
			}, nil
		}
	}
	// H11 / R5-07：校验签发数据库实例标识 db_instance_id（强绑定任务不允许缺省 DBInstanceID）
	if in.DBInstanceID != "" && in.CurrentDBInstID != "" && in.DBInstanceID != in.CurrentDBInstID {
		return UpgradeTransitionResult{
			Status:       UpgradeTransitionRejected,
			Record:       rec,
			RejectReason: fmt.Sprintf("db_instance_id mismatch with master: got %q want %q", in.DBInstanceID, in.CurrentDBInstID),
		}, nil
	}
	if rec.DBInstanceID != "" {
		if in.CurrentDBInstID != "" && rec.DBInstanceID != in.CurrentDBInstID {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("record db_instance_id %q does not match master %q", rec.DBInstanceID, in.CurrentDBInstID),
			}, nil
		}
		if rec.TaskUID != "" && strings.TrimSpace(in.DBInstanceID) == "" {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("bound task missing db_instance_id (want %q)", rec.DBInstanceID),
			}, nil
		}
		if in.DBInstanceID != "" && in.DBInstanceID != rec.DBInstanceID {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("db_instance_id mismatch: got %q want %q", in.DBInstanceID, rec.DBInstanceID),
			}, nil
		}
	}
	// 校验目标版本
	if rec.TargetVersion != "" {
		gotVer := normalizeUpgradeVersionStore(in.Version)
		wantVer := normalizeUpgradeVersionStore(rec.TargetVersion)
		if in.Phase == "confirmed" && gotVer == "" {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: "confirmed result missing version",
			}, nil
		}
		if gotVer != "" && gotVer != wantVer {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("version mismatch: got %q want %q", in.Version, rec.TargetVersion),
			}, nil
		}
	}
	// H11 / R5-07：校验预期二进制摘要（若任务记录了 expected_sha256，ready/installed/confirmed 必须提供且匹配）
	if rec.ExpectedSHA256 != "" {
		gotSHA := strings.TrimSpace(in.BinarySHA256)
		needDigest := in.Phase == "confirmed" || in.Phase == "installed" || (rec.TaskUID != "" && in.Phase == "ready")
		if needDigest && gotSHA == "" {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("%s result missing binary_sha256", in.Phase),
			}, nil
		}
		if gotSHA != "" && !strings.EqualFold(gotSHA, strings.TrimSpace(rec.ExpectedSHA256)) {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("binary_sha256 mismatch: got %q want %q", gotSHA, rec.ExpectedSHA256),
			}, nil
		}
	}
	// H11 / R5-07：校验进程代次（任务已绑定 generation 后，installed/confirmed/rolled_back 必须携带且精确匹配）
	if rec.Generation != "" {
		gotGen := strings.TrimSpace(in.Generation)
		needGen := rec.TaskUID != "" && (in.Phase == "installed" || in.Phase == "confirmed" || in.Phase == "rolled_back")
		if needGen && gotGen == "" {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("bound task missing generation for phase %s (want %q)", in.Phase, rec.Generation),
			}, nil
		}
		if gotGen != "" && gotGen != rec.Generation {
			return UpgradeTransitionResult{
				Status:       UpgradeTransitionRejected,
				Record:       rec,
				RejectReason: fmt.Sprintf("generation mismatch: got %q want %q", in.Generation, rec.Generation),
			}, nil
		}
	}

	// 终态校验：同终态幂等 ACK，不同终态视为冲突——落盘留痕且绝不 ACK（H11）。
	if isUpgradeTerminalStateStore(rec.State) {
		if in.Finished && rec.State == in.TargetState {
			return UpgradeTransitionResult{
				Status: UpgradeTransitionIdempotentSameTerminal,
				Record: rec,
			}, nil
		}
		if !in.Finished {
			return UpgradeTransitionResult{
				Status: UpgradeTransitionNonAdvancing,
				Record: rec,
			}, nil
		}
		// R5-18：conflict_note 统一脱敏并按 UTF-8 边界安全截断，避免多字节乱码或敏感凭据落盘
		note := logx.SanitizeError("", fmt.Sprintf("conflict at %d: db_state=%s vs reported_state=%s phase=%s version=%s task_uid=%s msg=%s",
			Now(), rec.State, in.TargetState, in.Phase, in.Version, in.TaskUID, in.Message), 512)
		if _, cerr := tx.ExecContext(ctx,
			`UPDATE agent_upgrades SET conflict_note = ? WHERE id = ? AND state = ?`,
			note, rec.ID, rec.State,
		); cerr != nil {
			return UpgradeTransitionResult{}, fmt.Errorf("store: record upgrade conflict %d: %w", rec.ID, cerr)
		}
		if cerr := tx.Commit(); cerr != nil {
			return UpgradeTransitionResult{}, fmt.Errorf("store: commit upgrade conflict %d: %w", rec.ID, cerr)
		}
		rec.ConflictNote = note
		allowAck := rec.State == UpgradeStateFailed && strings.HasPrefix(rec.Message, ManualCancelMessagePrefix)
		return UpgradeTransitionResult{
			Status:           UpgradeTransitionConflict,
			Record:           rec,
			RejectReason:     note,
			ConflictAllowAck: allowAck,
		}, nil
	}

	// 非终态正向推进必须单调递增
	if !in.Finished && upgradeProgressRankStore(in.TargetState) <= upgradeProgressRankStore(rec.State) {
		return UpgradeTransitionResult{
			Status: UpgradeTransitionNonAdvancing,
			Record: rec,
		}, nil
	}

	if upgradeTransitionBeforeUpdateHook != nil {
		upgradeTransitionBeforeUpdateHook(tx, rec.ID)
	}

	var finishedAt int64
	if in.Finished {
		finishedAt = Now()
	}
	gen := strings.TrimSpace(in.Generation)
	res, err := tx.ExecContext(ctx,
		`UPDATE agent_upgrades
		    SET state = ?,
		        message = ?,
		        finished_at = CASE WHEN ? > 0 THEN ? ELSE finished_at END,
		        generation = CASE WHEN generation = '' AND ? != '' THEN ? ELSE generation END
		  WHERE id = ? AND state = ? AND task_uid = ?`,
		in.TargetState, in.Message, finishedAt, finishedAt, gen, gen, rec.ID, rec.State, rec.TaskUID,
	)
	if err != nil {
		return UpgradeTransitionResult{}, fmt.Errorf("store: conditional update agent upgrade %d: %w", rec.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return UpgradeTransitionResult{}, fmt.Errorf("store: rows affected agent upgrade %d: %w", rec.ID, err)
	}
	if affected == 0 {
		return UpgradeTransitionResult{
			Status:       UpgradeTransitionZeroRows,
			Record:       rec,
			RejectReason: "conditional update affected 0 rows",
		}, nil
	}
	if err := tx.Commit(); err != nil {
		return UpgradeTransitionResult{}, fmt.Errorf("store: commit upgrade transition %d: %w", rec.ID, err)
	}
	rec.State = in.TargetState
	rec.Message = in.Message
	if finishedAt > 0 {
		rec.FinishedAt = finishedAt
	}
	if rec.Generation == "" && gen != "" {
		rec.Generation = gen
	}
	return UpgradeTransitionResult{
		Status: UpgradeTransitionApplied,
		Record: rec,
	}, nil
}

func (s *Store) GetAgentUpgradeByID(ctx context.Context, id int64) (AgentUpgrade, error) {
	u, err := scanAgentUpgrade(s.DB.QueryRowContext(ctx,
		`SELECT `+agentUpgradeColumns+`
		   FROM agent_upgrades a
		  WHERE a.id = ?`,
		id,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentUpgrade{}, ErrNotFound
	}
	if err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: get agent upgrade %d: %w", id, err)
	}
	return u, nil
}

func (s *Store) GetLatestAgentUpgrade(ctx context.Context, nodeID int64) (AgentUpgrade, error) {
	u, err := scanAgentUpgrade(s.DB.QueryRowContext(ctx,
		`SELECT `+agentUpgradeColumns+`
		   FROM agent_upgrades a
		  WHERE a.node_id = ?
		  ORDER BY a.id DESC
		  LIMIT 1`,
		nodeID,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentUpgrade{}, ErrNotFound
	}
	if err != nil {
		return AgentUpgrade{}, fmt.Errorf("store: get latest agent upgrade for node %d: %w", nodeID, err)
	}
	return u, nil
}

func (s *Store) ListLatestAgentUpgrades(ctx context.Context) (map[int64]AgentUpgrade, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+agentUpgradeColumns+`
		   FROM agent_upgrades a
		   JOIN (SELECT node_id, MAX(id) AS max_id FROM agent_upgrades GROUP BY node_id) latest
		     ON a.id = latest.max_id`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list latest agent upgrades: %w", err)
	}
	defer rows.Close()
	out := make(map[int64]AgentUpgrade)
	for rows.Next() {
		u, err := scanAgentUpgrade(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan latest agent upgrade: %w", err)
		}
		out[u.NodeID] = u
	}
	return out, rows.Err()
}

// CleanupOldAgentUpgrades 删除早于 cutoffUnix 的已结束升级记录。
func (s *Store) CleanupOldAgentUpgrades(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx,
		`DELETE FROM agent_upgrades WHERE started_at < ? AND state IN (?, ?, ?)`,
		cutoffUnix, UpgradeStateSucceeded, UpgradeStateFailed, UpgradeStateRolledBack,
	)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup agent_upgrades: %w", err)
	}
	return res.RowsAffected()
}

// CancelAgentUpgrade 将非终态升级任务标记为 failed 并释放节点级互斥槽（FR5-J）。
// 若任务已处于终态，返回 (rec, rec.State, false, nil)；若不存在返回 ErrNotFound。
func (s *Store) CancelAgentUpgrade(ctx context.Context, expectedDBInstanceID string, id int64, reason string) (AgentUpgrade, string, bool, error) {
	cleanReason := logx.SanitizeError("", reason, 512)
	if cleanReason == "" {
		cleanReason = "manually marked failed by admin to release upgrade slot"
	}
	if !strings.HasPrefix(cleanReason, ManualCancelMessagePrefix) {
		cleanReason = logx.SanitizeError("", ManualCancelMessagePrefix+cleanReason, 512)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return AgentUpgrade{}, "", false, fmt.Errorf("store: begin cancel agent upgrade %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	if expectedDBInstanceID != "" {
		if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
			return AgentUpgrade{}, "", false, err
		}
	}
	rec, err := scanAgentUpgrade(tx.QueryRowContext(ctx,
		`SELECT `+agentUpgradeColumns+`
		   FROM agent_upgrades a
		  WHERE a.id = ?`,
		id,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentUpgrade{}, "", false, ErrNotFound
	}
	if err != nil {
		return AgentUpgrade{}, "", false, fmt.Errorf("store: select agent upgrade %d for cancel: %w", id, err)
	}
	prevState := rec.State
	if isUpgradeTerminalStateStore(rec.State) {
		return rec, prevState, false, nil
	}
	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE agent_upgrades
		    SET state = ?, message = ?, finished_at = ?
		  WHERE id = ? AND state = ?`,
		UpgradeStateFailed, cleanReason, now, rec.ID, prevState,
	)
	if err != nil {
		return AgentUpgrade{}, "", false, fmt.Errorf("store: cancel agent upgrade %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return AgentUpgrade{}, "", false, fmt.Errorf("store: cancel agent upgrade %d rows affected: %w", id, err)
	}
	if affected == 0 {
		return rec, prevState, false, nil
	}
	if err := tx.Commit(); err != nil {
		return AgentUpgrade{}, "", false, fmt.Errorf("store: commit cancel agent upgrade %d: %w", id, err)
	}
	rec.State = UpgradeStateFailed
	rec.Message = cleanReason
	rec.FinishedAt = now
	return rec, prevState, true, nil
}

// ListActiveUpgradesInStates 列出所有处于指定中间态的升级任务，供主控周期到期复核扫描（FR7-J）。
func (s *Store) ListActiveUpgradesInStates(ctx context.Context, states []string) ([]AgentUpgrade, error) {
	if len(states) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(states))
	args := make([]any, 0, len(states))
	for i, st := range states {
		placeholders[i] = "?"
		args = append(args, st)
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+agentUpgradeColumns+`
		   FROM agent_upgrades a
		  WHERE a.state IN (`+strings.Join(placeholders, ",")+`)
		  ORDER BY a.id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list active agent upgrades: %w", err)
	}
	defer rows.Close()
	var out []AgentUpgrade
	for rows.Next() {
		u, err := scanAgentUpgrade(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan active agent upgrade: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ReapStaleAgentUpgradeTx 在单事务内按原任务 ID、任务 UID 与原中间态（仅限 pending/downloading/switching）
// 条件收敛超时/失联任务为 failed 并释放节点级互斥槽，绝不误释放已推进到 connected/ready/installed 的任务（FR7-J）。
func (s *Store) ReapStaleAgentUpgradeTx(
	ctx context.Context,
	expectedDBInstanceID string,
	id int64,
	expectedState string,
	expectedTaskUID string,
	message string,
) (bool, error) {
	switch expectedState {
	case UpgradeStatePending, UpgradeStateDownloading, UpgradeStateSwitching:
	default:
		return false, nil
	}
	cleanMsg := logx.SanitizeError("", message, 512)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin reap stale agent upgrade %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()
	if expectedDBInstanceID != "" {
		if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
			return false, err
		}
	}
	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE agent_upgrades
		    SET state = ?, message = ?, finished_at = ?
		  WHERE id = ? AND state = ? AND task_uid = ?`,
		UpgradeStateFailed, cleanMsg, now, id, expectedState, expectedTaskUID,
	)
	if err != nil {
		return false, fmt.Errorf("store: reap stale agent upgrade %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: reap stale agent upgrade %d rows affected: %w", id, err)
	}
	if affected == 0 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit reap stale agent upgrade %d: %w", id, err)
	}
	return true, nil
}
