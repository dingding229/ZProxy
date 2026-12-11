package store

import (
	"context"
	"testing"
)

func TestIPListRevisionSaveAndLoad(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	got, err := st.LoadIPListRevision(ctx)
	if err != nil {
		t.Fatalf("LoadIPListRevision initial: %v", err)
	}
	if got != 0 {
		t.Fatalf("expected initial revision 0, got %d", got)
	}

	if err := st.SaveIPListRevision(ctx, 1700000000001); err != nil {
		t.Fatalf("SaveIPListRevision first: %v", err)
	}
	got, err = st.LoadIPListRevision(ctx)
	if err != nil {
		t.Fatalf("LoadIPListRevision after first save: %v", err)
	}
	if got != 1700000000001 {
		t.Fatalf("expected 1700000000001, got %d", got)
	}

	if err := st.SaveIPListRevision(ctx, 1700000000099); err != nil {
		t.Fatalf("SaveIPListRevision overwrite: %v", err)
	}
	got, err = st.LoadIPListRevision(ctx)
	if err != nil {
		t.Fatalf("LoadIPListRevision after overwrite: %v", err)
	}
	if got != 1700000000099 {
		t.Fatalf("expected 1700000000099, got %d", got)
	}
}
