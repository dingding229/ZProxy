// Package storetest provides fixtures shared by external tests. Application code
// must use the normal repositories, not these test setup and observation helpers.
package storetest

import (
	"context"
	"fmt"
	"testing"

	"zproxy/internal/master/store"
)

// SeedAdminSession goes through the same credential checks as a login, including
// when a test has just changed credentials through a second database handle.
func SeedAdminSession(ctx context.Context, st *store.Store, sess store.Session) error {
	a, err := st.GetAdminByID(ctx, sess.AdminID)
	if err != nil {
		return err
	}
	ok, err := st.CreateSessionIfCredentialMatches(ctx, sess, a.CredentialVersion, a.TOTPEnabled, st.CurrentDBInstanceID())
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("storetest: admin %d credentials changed", sess.AdminID)
	}
	return nil
}

func SeedPortalSession(ctx context.Context, st *store.Store, sess store.UserSession) (store.UserSession, error) {
	u, err := st.GetUser(ctx, sess.UserID)
	if err != nil {
		return store.UserSession{}, err
	}
	created, ok, err := st.CreateUserSessionIfCredentialMatches(ctx, sess, u.CredentialVersion, u.TOTPEnabled, st.CurrentDBInstanceID())
	if err != nil {
		return store.UserSession{}, err
	}
	if !ok {
		return store.UserSession{}, fmt.Errorf("storetest: user %d not eligible for portal session", u.ID)
	}
	return created, nil
}

// Upgrade reads the exact historical task under test, not the node's latest task.
func Upgrade(t testing.TB, st *store.Store, id int64) store.AgentUpgrade {
	t.Helper()
	u := store.AgentUpgrade{ID: id}
	err := st.DB.QueryRowContext(t.Context(), `SELECT state, message, finished_at, generation, conflict_note FROM agent_upgrades WHERE id = ?`, id).
		Scan(&u.State, &u.Message, &u.FinishedAt, &u.Generation, &u.ConflictNote)
	if err != nil {
		t.Fatalf("read upgrade %d: %v", id, err)
	}
	return u
}

func Issue(t testing.TB, st *store.Store, id int64) store.ErrorLog {
	t.Helper()
	for offset := 0; ; {
		rows, total, err := st.ListErrorLogs(t.Context(), store.ErrorLogFilter{Offset: offset})
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ID == id {
				return row
			}
		}
		offset += len(rows)
		if len(rows) == 0 || offset >= total {
			t.Fatalf("missing issue %d", id)
		}
	}
}
