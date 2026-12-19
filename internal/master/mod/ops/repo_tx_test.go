package ops_test

import (
	"database/sql"
	"errors"
	"testing"

	"zproxy/internal/master/mod/ops"
)

func TestAuditAndEventShareCallerTransaction(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	repo := st.OpsRepository()
	abort := errors.New("rollback demo transaction")
	for _, rollback := range []bool{true, false} {
		err := st.WithTx(ctx, "demo", func(tx *sql.Tx) error {
			if err := ops.InsertAuditTx(ctx, tx, "Demo", "demo.change", "Demo", nil, "192.0.2.1", 123); err != nil {
				return err
			}
			if err := ops.InsertEventTx(ctx, tx, "demo.change", 1, 2, 3, `{}`, 123); err != nil {
				return err
			}
			if rollback {
				return abort
			}
			return nil
		})
		if (rollback && !errors.Is(err, abort)) || (!rollback && err != nil) {
			t.Fatalf("rollback=%v: %v", rollback, err)
		}
		logs, err := repo.ListAuditLogs(ctx, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		events, total, err := repo.ListEvents(ctx, ops.EventFilter{Type: "demo.change"})
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if rollback {
			want = 0
		}
		if len(logs) != want || total != want || len(events) != want {
			t.Fatalf("rollback=%v: audit=%d events=%d total=%d", rollback, len(logs), len(events), total)
		}
		if !rollback && (logs[0].CreatedAt != 123 || events[0].CreatedAt != 123 || events[0].NodeID != 3 || events[0].UserPlanID != 2 || events[0].UserID != 1) {
			t.Fatal("transaction changed event metadata")
		}
	}
}
