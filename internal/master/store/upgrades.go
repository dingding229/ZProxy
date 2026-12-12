package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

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

type AgentUpgrade struct {
	ID            int64  `json:"id"`
	NodeID        int64  `json:"node_id"`
	TargetVersion string `json:"target_version"`
	State         string `json:"state"`
	Message       string `json:"message"`
	StartedAt     int64  `json:"started_at"`
	FinishedAt    int64  `json:"finished_at"`
}

func (s *Store) CreateAgentUpgrade(ctx context.Context, nodeID int64, targetVersion, state, message string) (AgentUpgrade, error) {
	return s.CreateAgentUpgradeForInstance(ctx, "", nodeID, targetVersion, state, message)
}

// CreateAgentUpgradeForInstance 在写事务内校验 db_instance_id 后再插入升级记录（N07）。
func (s *Store) CreateAgentUpgradeForInstance(ctx context.Context, expectedDBInstanceID string, nodeID int64, targetVersion, state, message string) (AgentUpgrade, error) {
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
	res, err := tx.ExecContext(ctx,
		`INSERT INTO agent_upgrades (node_id, target_version, state, message, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, 0)`,
		nodeID, targetVersion, state, message, now,
	)
	if err != nil {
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
		ID:            id,
		NodeID:        nodeID,
		TargetVersion: targetVersion,
		State:         state,
		Message:       message,
		StartedAt:     now,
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

const agentUpgradeColumns = `a.id, a.node_id, a.target_version, a.state, a.message, a.started_at, a.finished_at`

func scanAgentUpgrade(scan func(dest ...any) error) (AgentUpgrade, error) {
	var u AgentUpgrade
	if err := scan(&u.ID, &u.NodeID, &u.TargetVersion, &u.State, &u.Message, &u.StartedAt, &u.FinishedAt); err != nil {
		return AgentUpgrade{}, err
	}
	return u, nil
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
