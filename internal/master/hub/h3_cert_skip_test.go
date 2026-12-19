package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type toggleCertResolver struct {
	fail atomic.Bool
}

func (r *toggleCertResolver) ResolveInboundSettings(_ context.Context, protocol string, raw json.RawMessage) (json.RawMessage, error) {
	if protocol == wire.ProtoAnyTLS && r.fail.Load() {
		return nil, fmt.Errorf("cert 999: %w", certs.ErrCertNeedsReentry)
	}
	return raw, nil
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHubCertSkipSurfacesErrorDedupLogsAndNoSelfHealLoop(t *testing.T) {
	resolver := &toggleCertResolver{}
	resolver.fail.Store(true)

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
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-1", Address: "1.2.3.4", TokenHash: auth.HashToken(token)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	var logBuf syncBuffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := hub.New(st, log,
		hub.WithCertResolver(resolver),
		hub.WithConfigSelfHealInterval(60*time.Millisecond),
		hub.WithConfigSelfHealStale(40*time.Millisecond),
	)
	t.Cleanup(func() { h.Close() })

	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "good-socks", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create good inbound: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "bad-anytls", Protocol: wire.ProtoAnyTLS,
		Listen: "::", Port: 8443, SettingsJSON: `{}`, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create bad inbound: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion: "test-1", ProtocolVersion: wire.ProtocolVersion,
	})
	if err := conn.Write(dctx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	// 在独立读协程中持续接收消息，避免对 coder/websocket 的 conn.Read 设短超时把连接关掉
	readCtx, readCancel := context.WithCancel(ctx)
	defer readCancel()
	applyCh := make(chan wire.ConfigApply, 16)
	readErrCh := make(chan error, 1)
	go func() {
		for {
			_, raw, rerr := conn.Read(readCtx)
			if rerr != nil {
				readErrCh <- rerr
				return
			}
			env, derr := wire.Decode(raw)
			if derr == nil && env.Type == wire.TypeConfigApply {
				var a wire.ConfigApply
				if err := json.Unmarshal(env.Data, &a); err == nil {
					applyCh <- a
				}
			}
		}
	}()

	// 初始 config.apply 必须正常下发（只含 good-socks）
	var apply wire.ConfigApply
	select {
	case apply = <-applyCh:
	case rerr := <-readErrCh:
		t.Fatalf("read initial config.apply failed: %v", rerr)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for initial config.apply")
	}
	if len(apply.Inbounds) != 1 || apply.Inbounds[0].Tag != "good-socks" {
		t.Fatalf("expected only good-socks in initial apply, got %+v", apply.Inbounds)
	}

	// Agent 上报 config.result{Revision: apply.Revision, OK: true}
	crBytes, _ := wire.Encode(wire.TypeConfigResult, "", wire.ConfigResult{
		Revision: apply.Revision, OK: true,
	})
	if err := conn.Write(dctx, websocket.MessageText, crBytes); err != nil {
		t.Fatalf("write config.result: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var foundErr bool
	for time.Now().Before(deadline) {
		stInfo, ok := h.Status(node.ID)
		if ok && stInfo.ConfigResult != nil && !stInfo.ConfigResult.OK {
			for _, e := range stInfo.ConfigResult.Errors {
				if e.Tag == "bad-anytls" && strings.Contains(e.Error, "cert 999") {
					foundErr = true
					break
				}
			}
			if foundErr {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !foundErr {
		stInfo, _ := h.Status(node.ID)
		t.Fatalf("expected Status().ConfigResult to surface bad-anytls cert error, got %+v", stInfo.ConfigResult)
	}

	// 验证自愈巡检不会因为 Status().ConfigResult.OK == false 而死循环重发
	select {
	case extra := <-applyCh:
		t.Fatalf("expected no self-heal re-push when applied revision matches DB, got apply: %+v", extra)
	case <-time.After(250 * time.Millisecond):
	}

	// 手动再触发一次 NotifyConfigChanged：事件与 Error 日志均应按 10 分钟去重（第 2 次降级为 Debug）
	h.NotifyConfigChanged(node.ID)
	select {
	case <-applyCh:
	case rerr := <-readErrCh:
		t.Fatalf("read second config.apply failed: %v", rerr)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for second config.apply")
	}
	events, _, err := st.ListEvents(ctx, store.EventFilter{Limit: 20})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var certSkipCount int
	for _, ev := range events {
		if ev.Type == store.EventInboundCertSkipped {
			certSkipCount++
		}
	}
	if certSkipCount != 1 {
		t.Fatalf("expected 1 deduplicated inbound.cert_skipped event, got %d", certSkipCount)
	}
	logs := logBuf.String()
	errLogs := strings.Count(logs, `level=ERROR msg="inbound skipped due to cert resolution error"`)
	dbgLogs := strings.Count(logs, `level=DEBUG msg="inbound still skipped due to cert resolution error (deduplicated)"`)
	if errLogs != 1 || dbgLogs < 1 {
		t.Fatalf("expected 1 ERROR log and >=1 DEBUG log for deduplicated cert skip, got errLogs=%d dbgLogs=%d\nlogs:\n%s", errLogs, dbgLogs, logs)
	}

	// 证书修复后重新下发，两个入站都应恢复，且 Status 变为 OK
	resolver.fail.Store(false)
	h.NotifyConfigChanged(node.ID)
	var apply2 wire.ConfigApply
	select {
	case apply2 = <-applyCh:
	case rerr := <-readErrCh:
		t.Fatalf("read recovered config.apply failed: %v", rerr)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for recovered config.apply")
	}
	if len(apply2.Inbounds) != 2 {
		t.Fatalf("expected both inbounds after cert fix, got %+v", apply2.Inbounds)
	}
	crBytes2, _ := wire.Encode(wire.TypeConfigResult, "", wire.ConfigResult{
		Revision: apply2.Revision, OK: true,
	})
	_ = conn.Write(dctx, websocket.MessageText, crBytes2)

	deadline = time.Now().Add(2 * time.Second)
	var recovered bool
	for time.Now().Before(deadline) {
		stInfo, ok := h.Status(node.ID)
		if ok && stInfo.ConfigResult != nil && stInfo.ConfigResult.OK && len(stInfo.ConfigResult.Errors) == 0 {
			recovered = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !recovered {
		stInfo, _ := h.Status(node.ID)
		t.Fatalf("expected Status().ConfigResult to recover to OK, got %+v", stInfo.ConfigResult)
	}
}
