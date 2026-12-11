-- +goose Up
-- REVIEW-v1-master: 覆盖高频 60s 轮询 CountUnresolvedErrors (WHERE level='error' AND resolved_at=0)
-- 以及默认未解决列表分页 (WHERE resolved_at=0 ORDER BY last_at DESC, id DESC)，消除全表扫描与 TEMP B-TREE。
CREATE INDEX IF NOT EXISTS idx_error_logs_resolved_level_last
  ON error_logs(resolved_at, level, last_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_error_logs_resolved_last
  ON error_logs(resolved_at, last_at DESC, id DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_error_logs_resolved_last;
DROP INDEX IF EXISTS idx_error_logs_resolved_level_last;
