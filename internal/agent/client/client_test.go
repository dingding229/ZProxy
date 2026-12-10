package client

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

func TestWithJitterBounds(t *testing.T) {
	if got := withJitter(0); got != 0 {
		t.Fatalf("withJitter(0) = %v, want 0", got)
	}
	base := 10 * time.Second
	for i := 0; i < 50; i++ {
		got := withJitter(base)
		if got < 8*time.Second || got > 12*time.Second {
			t.Fatalf("withJitter(%v) = %v out of [8s, 12s]", base, got)
		}
	}
}

func TestPendingUpgradeResultStashAndTake(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := New(&config.Config{MasterURL: "http://127.0.0.1:1", Token: "tok"}, log)
	if got := c.takePendingUpgradeResult(); got != nil {
		t.Fatalf("expected nil initially, got %+v", got)
	}
	c.stashPendingUpgradeResult(wire.UpgradeResult{OK: false, Version: "0.0.99", Error: "boom"})
	got := c.takePendingUpgradeResult()
	if got == nil || got.Version != "0.0.99" || got.Error != "boom" {
		t.Fatalf("unexpected stashed result: %+v", got)
	}
	if again := c.takePendingUpgradeResult(); again != nil {
		t.Fatalf("expected nil after take, got %+v", again)
	}
}

func TestClientRunOnceHandshakeAndMessages(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := manager.New(dir, log)
	defer mgr.Close()

	rep, err := traffic.NewReporter(filepath.Join(dir, "traffic-pending.json"))
	if err != nil {
		t.Fatalf("NewReporter: %v", err)
	}
	// 预先制造两批未确认流量，验证收到 traffic.ack 后立即上报被提升的第二批
	r1, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "in-1", Up: 100, Down: 200}}, nil)
	if err != nil {
		t.Fatalf("CollectAndSave 1: %v", err)
	}
	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "in-1", Up: 50, Down: 75}}, nil); err != nil {
		t.Fatalf("CollectAndSave 2: %v", err)
	}

	var (
		mu             sync.Mutex
		gotHello       bool
		gotConfigRes   bool
		gotConnList    bool
		gotUpgradeFail bool
		trafficSeqs    []uint64
	)
	doneCh := make(chan struct{})
	var doneOnce sync.Once
	checkDone := func() {
		mu.Lock()
		ok := gotHello && gotConfigRes && gotConnList && gotUpgradeFail && len(trafficSeqs) >= 2
		mu.Unlock()
		if ok {
			doneOnce.Do(func() { close(doneCh) })
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wire.AgentWSPath {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()

		ctx := r.Context()
		// 1. 读 hello
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		env, err := wire.Decode(data)
		if err != nil || env.Type != wire.TypeHello {
			return
		}
		mu.Lock()
		gotHello = true
		mu.Unlock()

		// 2. 回 welcome
		wb, _ := wire.Encode(wire.TypeWelcome, "", wire.Welcome{
			NodeID:               1,
			NodeName:             "test-node",
			HeartbeatIntervalSec: 60,
			TrafficIntervalSec:   60,
			ServerTime:           time.Now().Unix(),
		})
		if err := ws.Write(ctx, websocket.MessageText, wb); err != nil {
			return
		}

		// 3. 下发 config.apply、conn.list、upgrade（无 upgrader）
		send := func(typ wire.Type, id string, payload any) {
			b, _ := wire.Encode(typ, id, payload)
			_ = ws.Write(ctx, websocket.MessageText, b)
		}
		send(wire.TypeConfigApply, "cfg-1", wire.ConfigApply{Revision: 7})
		send(wire.TypeConnList, "cl-1", wire.ConnList{})
		send(wire.TypeUpgrade, "up-1", wire.Upgrade{Version: "9.9.9"})

		// 4. 读取响应并确认第一批流量
		ackedFirst := false
		for {
			_, mdata, err := ws.Read(ctx)
			if err != nil {
				return
			}
			menv, err := wire.Decode(mdata)
			if err != nil {
				continue
			}
			switch menv.Type {
			case wire.TypeConfigResult:
				res, err := wire.DecodeData[wire.ConfigResult](menv)
				if err == nil && res.OK && res.Revision == 7 {
					mu.Lock()
					gotConfigRes = true
					mu.Unlock()
				}
			case wire.TypeConnListResp:
				if menv.ID == "cl-1" {
					mu.Lock()
					gotConnList = true
					mu.Unlock()
				}
			case wire.TypeUpgradeResult:
				res, err := wire.DecodeData[wire.UpgradeResult](menv)
				if err == nil && !res.OK && menv.ID == "up-1" {
					mu.Lock()
					gotUpgradeFail = true
					mu.Unlock()
				}
			case wire.TypeTrafficReport:
				tr, err := wire.DecodeData[wire.TrafficReport](menv)
				if err == nil {
					mu.Lock()
					trafficSeqs = append(trafficSeqs, tr.Seq)
					mu.Unlock()
					if !ackedFirst && tr.Seq == r1.Seq {
						ackedFirst = true
						send(wire.TypeTrafficAck, "", wire.TrafficAck{Seq: r1.Seq})
					}
				}
			}
			checkDone()
		}
	}))
	defer srv.Close()

	cfg := &config.Config{
		MasterURL: srv.URL,
		Token:     "test-token",
		DataDir:   dir,
	}
	c := New(cfg, log,
		WithHTTPClient(srv.Client()),
		WithManager(mgr),
		WithTrafficReporter(rep),
		WithBackoff(10*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond),
		WithCapabilities([]string{wire.CapRouting, wire.CapDiag}),
	)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx) }()

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		cancel()
		<-runDone
		mu.Lock()
		t.Fatalf("timed out waiting for client messages: hello=%v cfg=%v connList=%v upgradeFail=%v trafficSeqs=%v",
			gotHello, gotConfigRes, gotConnList, gotUpgradeFail, trafficSeqs)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned err: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Run did not exit after cancel")
	}
}
