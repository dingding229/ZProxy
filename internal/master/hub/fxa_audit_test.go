package hub

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestFXA_H01_WelcomeIsAlwaysFirstMessageEvenUnderConcurrentSend 验证 FA-A-H01：
// ServeWS 必须在 registerSession 暴露会话之前先把 welcome 入队，
// 确保并发 Hub.Send / NotifyConfigChanged 绝不会抢在 welcome 之前发给 Agent。
func TestFXA_H01_WelcomeIsAlwaysFirstMessageEvenUnderConcurrentSend(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	token, err := auth.RandomToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-h01", Address: "1.2.3.4", TokenHash: auth.HashToken(token)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { h.Close() })

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 持续并发向该节点发送消息，模拟高频 NotifyConfigChanged / 策略广播（控制在 sendCh 64 容量内，专测首帧顺序）
	stopSpam := make(chan struct{})
	var spamWG sync.WaitGroup
	spamWG.Add(1)
	go func() {
		defer spamWG.Done()
		for {
			select {
			case <-stopSpam:
				return
			default:
				_ = h.Send(node.ID, wire.TypeOnlineIPPolicy, wire.OnlineIPPolicy{Revision: 1})
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()
	defer func() {
		close(stopSpam)
		spamWG.Wait()
	}()

	// 连续建立 15 次握手，每次第一帧必须是 TypeWelcome
	for i := range 15 {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		headers := http.Header{"Authorization": []string{"Bearer " + token}}
		conn, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPHeader: headers})
		if err != nil {
			cancel()
			t.Fatalf("round %d dial: %v", i, err)
		}
		hb, err := wire.Encode(wire.TypeHello, "", wire.Hello{
			AgentVersion:    "v1.0.0",
			ProtocolVersion: wire.ProtocolVersion,
		})
		if err != nil {
			_ = conn.CloseNow()
			cancel()
			t.Fatalf("encode hello: %v", err)
		}
		if err := conn.Write(dctx, websocket.MessageText, hb); err != nil {
			_ = conn.CloseNow()
			cancel()
			t.Fatalf("round %d write hello: %v", i, err)
		}
		_, data, err := conn.Read(dctx)
		_ = conn.CloseNow()
		cancel()
		if err != nil {
			t.Fatalf("round %d read first frame: %v", i, err)
		}
		env, err := wire.Decode(data)
		if err != nil {
			t.Fatalf("round %d decode: %v", i, err)
		}
		if env.Type != wire.TypeWelcome {
			t.Fatalf("round %d: first frame must be %q, got %q (concurrent send beat welcome!)", i, wire.TypeWelcome, env.Type)
		}
	}
}

// TestFXA_M01_SendSuccessDoesNotResetApplyFailureBackoff 验证 FA-A-M01：
// 推送配置入队成功（recordSuccess）不得清零 Agent 临时应用错误的指数退避计数。
func TestFXA_M01_SendSuccessDoesNotResetApplyFailureBackoff(t *testing.T) {
	ns := &nodeConfigSync{}
	t0 := time.Unix(1_700_000_000, 0)

	// 1. Agent 上报第一次临时应用错误（rev=5）→ 退避 5s
	ns.recordApplyFailure(t0, 5, false)
	// 2. 下一次自愈巡检下发成功入队
	ns.recordSuccess(t0.Add(10 * time.Second))
	// 3. Agent 再次上报同一版本临时应用错误 → 应进入第 2 级退避（10s），而非重新回到 5s
	t1 := t0.Add(11 * time.Second)
	ns.recordApplyFailure(t1, 5, false)

	// 在 t1+6s 时（>5s 但 <10s）仍应处于退避期内
	ns.coalesceMu.Lock()
	nextRetry := ns.nextRetry
	ns.coalesceMu.Unlock()
	if !t1.Add(6 * time.Second).Before(nextRetry) {
		t.Fatalf("FA-A-M01: apply failure backoff was reset by recordSuccess; expected nextRetry > t1+6s, got %v (t1=%v)", nextRetry, t1)
	}

	// 4. Agent 最终应用成功后，退避计数与时间清零
	ns.recordApplyOK()
	ns.coalesceMu.Lock()
	cleared := ns.nextRetry.IsZero()
	ns.coalesceMu.Unlock()
	if !cleared {
		t.Fatalf("expected nextRetry cleared after recordApplyOK")
	}
}
