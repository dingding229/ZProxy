package backup

import (
	"context"
	"errors"
	"testing"
)

func TestUploadWithConfigNonBlockingBusy(t *testing.T) {
	svc := &Service{}
	svc.uploadMu.Lock()
	defer svc.uploadMu.Unlock()

	_, err := svc.uploadWithConfig(context.Background(), "zproxy-20260101-000000.db.gz", RemoteSettings{}, true)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("uploadWithConfig while locked err = %v, want ErrBusy", err)
	}
}
