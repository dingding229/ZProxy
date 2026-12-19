package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type nonFlusherRW struct {
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func (w *nonFlusherRW) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *nonFlusherRW) WriteHeader(code int) {
	w.code = code
}

func (w *nonFlusherRW) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.buf.Write(p)
}

// TestR5_16_NodeLogsSSEThroughRealServerHandler 验证 R5-16 HTTP 部分：
//  1. 经过真实 Server.Handler()（含 statusRecorder、withAPIGuard 的 releaseBeforeWriteRW、withBodyLimit）访问
//     GET /api/nodes/{id}/logs 时返回 200 text/event-stream 并立刻收到首帧 ": connected" 与实时日志帧（修复前返回 500）；
//  2. SSE 连接保持打开期间，writeBarrier.BeginMaintenance 可立即完成，证明 releaseBeforeWriteRW 已在首写/Flush 时释放 admin_get 读票；
//  3. 当最底层 ResponseWriter 确实不支持 Flush 时，仍返回 500 streaming unsupported。
func TestR5_16_NodeLogsSSEThroughRealServerHandler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv, st, _ := newR2BarrierTestServer(t)
	cookie := r2LoginCookie(t, srv, "adminpass")

	rawToken := "r516-node-token"
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "r516-node", Address: "198.51.100.16", TokenHash: auth.HashToken(rawToken)})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. 连接模拟 Agent WebSocket，完成 Hello/Welcome 并在收到 logs.tail(follow=true) 后回发一条日志片段。
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawToken}},
	})
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "test done")

	helloBytes, err := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		SysInfo:         wire.SysInfo{OS: "linux", Arch: "amd64"},
	})
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	if err := wsConn.Write(ctx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	// 读取 Welcome 确认会话已建立，并发送首条心跳使节点进入在线状态
	_, welcomeRaw, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	welcomeEnv, err := wire.Decode(welcomeRaw)
	if err != nil || welcomeEnv.Type != wire.TypeWelcome {
		t.Fatalf("expected welcome, got type=%q err=%v", welcomeEnv.Type, err)
	}
	hbBytes, err := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Revision: 1,
	})
	if err != nil {
		t.Fatalf("encode heartbeat: %v", err)
	}
	if err := wsConn.Write(ctx, websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}

	// 后台循环：收到 logs.tail(follow=true) 后推送一条日志帧
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		for {
			_, msg, rerr := wsConn.Read(ctx)
			if rerr != nil {
				return
			}
			env, derr := wire.Decode(msg)
			if derr != nil {
				continue
			}
			if env.Type == wire.TypeLogsTail {
				tail, terr := wire.DecodeData[wire.LogsTail](env)
				if terr == nil && tail.Follow {
					chunkBytes, _ := wire.Encode(wire.TypeLogsChunk, "", wire.LogsChunk{
						Source: tail.Source,
						Lines:  []string{"r516-live-log-line"},
					})
					_ = wsConn.Write(ctx, websocket.MessageText, chunkBytes)
				}
			}
		}
	}()

	// 等待 Hub 标记节点在线
	deadline := time.Now().Add(3 * time.Second)
	for !srv.hub.Online(node.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.hub.Online(node.ID) {
		t.Fatalf("node %d did not become online", node.ID)
	}

	// 2. 通过真实 Server.Handler() 发起 SSE 请求
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	req, err := http.NewRequestWithContext(sseCtx, http.MethodGet, fmt.Sprintf("%s/api/nodes/%d/logs?source=agent&lines=10", ts.URL, node.ID), nil)
	if err != nil {
		t.Fatalf("new sse request: %v", err)
	}
	req.AddCookie(cookie)

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /api/nodes/%d/logs: %v", node.ID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for node logs SSE, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", ct)
	}

	// 验证立即收到首帧 ": connected" 与后续日志数据帧
	reader := bufio.NewReader(resp.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read first SSE line: %v", err)
	}
	if strings.TrimSpace(firstLine) != ": connected" {
		t.Fatalf("first SSE line = %q, want \": connected\"", firstLine)
	}

	gotLiveLine := false
	for i := 0; i < 10; i++ {
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			t.Fatalf("read SSE data line: %v", rerr)
		}
		if strings.Contains(line, "r516-live-log-line") {
			gotLiveLine = true
			break
		}
	}
	if !gotLiveLine {
		t.Fatalf("did not receive live log chunk over SSE")
	}

	// 3. SSE 连接保持打开期间，验证数据库恢复写屏障可立即进入维护态（说明 admin_get 读票已在首写/Flush 释放）
	maintCtx, maintCancel := context.WithTimeout(ctx, 2*time.Second)
	defer maintCancel()
	if err := srv.writeBarrier.BeginMaintenance(maintCtx); err != nil {
		t.Fatalf("BeginMaintenance blocked by open SSE stream: %v", err)
	}
	srv.writeBarrier.EndMaintenance()

	// 关闭 SSE 客户端
	sseCancel()
	_ = resp.Body.Close()

	// 4. 最底层 ResponseWriter 不支持 Flush 时，仍应返回 500 streaming unsupported
	nfReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/nodes/%d/logs?source=agent&lines=10", node.ID), nil)
	nfReq.AddCookie(cookie)
	nfRW := &nonFlusherRW{}
	srv.Handler().ServeHTTP(nfRW, nfReq)
	if nfRW.code != http.StatusInternalServerError {
		t.Fatalf("non-flusher writer status = %d, want 500 (body=%s)", nfRW.code, nfRW.buf.String())
	}
	if !strings.Contains(nfRW.buf.String(), "streaming unsupported") {
		t.Fatalf("non-flusher writer body = %q, want streaming unsupported", nfRW.buf.String())
	}

	_ = wsConn.Close(websocket.StatusNormalClosure, "done")
	cancel()
	<-agentDone
}
