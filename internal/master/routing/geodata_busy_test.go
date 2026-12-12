package routing

import (
	"context"
	"errors"
	"testing"
)

func TestUpdateGeoDataNonBlockingBusy(t *testing.T) {
	svc := NewGeoService(nil, t.TempDir(), nil, nil)
	svc.mu.Lock()
	svc.updating[GeoKindGeoSite] = true
	svc.mu.Unlock()

	if _, err := svc.Update(context.Background(), GeoKindGeoSite); !errors.Is(err, ErrGeoUpdateBusy) {
		t.Fatalf("Update while busy err = %v, want ErrGeoUpdateBusy", err)
	}
}
