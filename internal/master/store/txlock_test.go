package store_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"zproxy/internal/master/store"
)

// TestSQLiteConcurrentReadWriteTx verifies that _txlock=immediate prevents
// SQLITE_BUSY_SNAPSHOT (517) under concurrent read-then-write transactions.
func TestSQLiteConcurrentReadWriteTx(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "txlock.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	const (
		workers = 16
		iters   = 50
	)
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				tx, err := st.DB.BeginTx(ctx, nil)
				if err != nil {
					errCh <- fmt.Errorf("w%d i%d begin: %w", workerID, i, err)
					return
				}
				var val string
				_ = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'txlock_counter'`).Scan(&val)
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO settings(key, value) VALUES('txlock_counter', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
					fmt.Sprintf("%d-%d", workerID, i),
				); err != nil {
					_ = tx.Rollback()
					errCh <- fmt.Errorf("w%d i%d write: %w", workerID, i, err)
					return
				}
				if err := tx.Commit(); err != nil {
					errCh <- fmt.Errorf("w%d i%d commit: %w", workerID, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent read->write tx failed: %v", err)
	}
}
