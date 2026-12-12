package shadowtls

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	shadowtls "github.com/sagernet/sing-shadowtls"
)

// A12：Start() 与 Close() 并发调用在 -race 下不得触发 WaitGroup 竞态。
func TestFinal_A12_StartCloseConcurrentRace(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for i := 0; i < 50; i++ {
		srv, err := New(Config{
			Tag:        "stls-test",
			Listen:     "127.0.0.1",
			Port:       0,
			TargetAddr: "127.0.0.1:18080",
			Users:      []shadowtls.User{{Name: "u1", Password: "secret"}},
			Logger:     log,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = srv.Start(context.Background())
		}()
		go func() {
			defer wg.Done()
			_ = srv.Close()
		}()
		wg.Wait()
		_ = srv.Close()
	}
}
