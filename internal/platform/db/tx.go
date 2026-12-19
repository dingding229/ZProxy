package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// WithTx 提交成功才返回 nil。操作名沿用原有的错误上下文。
func (s *Database) WithTx(ctx context.Context, operation string, fn func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin %s: %w", operation, err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit %s: %w", operation, err)
	}
	return nil
}

// DeleteBatched 按 rowid 分批删除过期行，批间短暂让出 SQLite 写锁，避免大表清理长时间阻塞并发写入。
func (s *Database) DeleteBatched(ctx context.Context, table, whereClause string, args ...any) (int64, error) {
	query := `DELETE FROM ` + table + ` WHERE rowid IN (SELECT rowid FROM ` + table + ` WHERE ` + whereClause + ` LIMIT ?)`
	qArgs := make([]any, len(args)+1)
	copy(qArgs, args)
	qArgs[len(args)] = defaultCleanupBatchSize

	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.DB.ExecContext(ctx, query, qArgs...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < defaultCleanupBatchSize {
			return total, nil
		}
		timer := time.NewTimer(defaultCleanupBatchYield)
		select {
		case <-ctx.Done():
			timer.Stop()
			return total, ctx.Err()
		case <-timer.C:
		}
	}
}
