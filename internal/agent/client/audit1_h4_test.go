package client

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/agent/config"
	"zproxy/internal/wire"
)

// TestH4SilentMasterTriggersPingReconnect 验证「接受连接并完成握手后不再读写/不回 pong」的假主控，
// Agent 在 ping 超时后主动断开并重连。
func TestH4SilentMasterTriggersPingReconnect(t *testing.T) {
	var connCount atomic.Int32
	blockCh := make(chan struct{})
	defer close(blockCh)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()

		// 读 hello
		_, data, err := c.Read(r.Context())
		if err != nil {
			return
		}
		env, err := wire.Decode(data)
		if err != nil || env.Type != wire.TypeHello {
			return
		}
		// 发 welcome
		b, err := wire.Encode(wire.TypeWelcome, "", wire.Welcome{
			NodeID:               1,
			NodeName:             "n1",
			ServerTime:           time.Now().Unix(),
			HeartbeatIntervalSec: 60,
			TrafficIntervalSec:   60,
		})
		if err != nil {
			return
		}
		if err := c.Write(r.Context(), websocket.MessageText, b); err != nil {
			return
		}
		connCount.Add(1)
		// 不再调用 c.Read（因此 coder/websocket 不会响应 Ping 帧），模拟网络静默黑洞
		<-blockCh
	}))
	defer srv.Close()

	cfg := &config.Config{
		MasterURL: strings.Replace(srv.URL, "http://", "http://", 1),
		Token:     "tok",
		DataDir:   t.TempDir(),
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cli := New(cfg, log,
		WithBackoff(50*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond),
		WithPingInterval(150*time.Millisecond),
		WithPongTimeout(200*time.Millisecond),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cli.Run(ctx)
	}()

	deadline := time.After(4 * time.Second)
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		if connCount.Load() >= 2 {
			cancel()
			<-done
			return
		}
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("expected agent to reconnect after ping timeout, got connCount=%d", connCount.Load())
		case <-tick.C:
		}
	}
}

// TestConfigApplyWorkerSurvivesPanicAndReportsFailure 验证：
// config_apply_worker 单次处理发生 panic 时：
// 1. 向主控上报 OK=false 的 config.result（包含 revision 与 panic 错误）；
// 2. worker 协程不退出，后续下发的新配置仍能正常应用并上报 OK=true。
func TestConfigApplyWorkerSurvivesPanicAndReportsFailure(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cli := New(cfg, log)

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []wire.ConfigResult
	var callNum atomic.Int32
	doneRev2 := make(chan struct{})

	writeMsg := func(_ context.Context, msgType wire.Type, _ string, payload any) error {
		if msgType != wire.TypeConfigResult {
			return nil
		}
		// 第 1 次调用模拟应用/回报过程中发生 panic，验证 worker 捕获并补发失败结果且不退出
		if callNum.Add(1) == 1 {
			panic("simulated config apply panic")
		}
		res, ok := payload.(wire.ConfigResult)
		if !ok {
			t.Errorf("unexpected payload type %T", payload)
			return nil
		}
		mu.Lock()
		results = append(results, res)
		mu.Unlock()
		if res.Revision == 2 {
			select {
			case <-doneRev2:
			default:
				close(doneRev2)
			}
		}
		return nil
	}

	enqueue := cli.startConfigApplyWorker(context.Background(), sessCtx, &wg, writeMsg)

	mkEnv := func(rev int64) wire.Envelope {
		b, _ := json.Marshal(wire.ConfigApply{Revision: rev})
		return wire.Envelope{Type: wire.TypeConfigApply, ID: "req", Data: b}
	}

	enqueue(mkEnv(1))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 再发 rev 2，验证 worker 仍活着并成功处理
	enqueue(mkEnv(2))
	select {
	case <-doneRev2:
	case <-time.After(2 * time.Second):
		t.Fatal("config_apply_worker exited after panic and failed to process subsequent rev 2")
	}

	sessCancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(results) != 2 {
		t.Fatalf("expected 2 config.result messages, got %+v", results)
	}
	if results[0].Revision != 1 || results[0].OK || len(results[0].Errors) == 0 || !strings.Contains(results[0].Errors[0].Error, "panic") {
		t.Fatalf("expected failed panic config.result for rev 1, got %+v", results[0])
	}
	if results[1].Revision != 2 || !results[1].OK {
		t.Fatalf("expected OK config.result for rev 2 after recovery, got %+v", results[1])
	}
}
