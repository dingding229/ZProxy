package ipgeo

import (
	"context"
	"errors"
	"testing"
)

func TestUpdateNonBlockingBusy(t *testing.T) {
	svc := &Service{dataDir: t.TempDir()}
	svc.updateMu.Lock()
	defer svc.updateMu.Unlock()

	if _, err := svc.Update(context.Background()); !errors.Is(err, ErrUpdateBusy) {
		t.Fatalf("Update while locked err = %v, want ErrUpdateBusy", err)
	}
	if _, err := svc.Rollback(); !errors.Is(err, ErrUpdateBusy) {
		t.Fatalf("Rollback while locked err = %v, want ErrUpdateBusy", err)
	}
}
