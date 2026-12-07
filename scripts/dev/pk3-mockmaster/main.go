// Package main 是 PK3 E2E 专用轻量模拟主控 + 本地载荷服务器。
// 不依赖主控侧 PK1 套餐接口，直接通过标准 wire 协议向真实 zproxy-agent 下发含限速/并发上限的 ConfigApply，
// 并记录 Agent 上报的 TrafficReport（含 PeakUpBps / PeakDownBps）。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/wire"
)

type trafficRecord struct {
	Seq   uint64             `json:"seq"`
	Time  int64              `json:"time"`
	Items []wire.TrafficItem `json:"items"`
}

type mockMaster struct {
	mu         sync.Mutex
	conn       *websocket.Conn
	writeMu    sync.Mutex
	appliedRev int64
	pendingRes map[string]chan wire.ConfigResult
	reports    []trafficRecord
}

func newMockMaster() *mockMaster {
	return &mockMaster{
		pendingRes: make(map[string]chan wire.ConfigResult),
	}
}

func (m *mockMaster) writeJSON(ctx context.Context, conn *websocket.Conn, typ wire.Type, id string, payload any) error {
	b, err := wire.Encode(typ, id, payload)
	if err != nil {
		return err
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, b)
}

func (m *mockMaster) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		log.Printf("ws accept error: %v", err)
		return
	}
	conn.SetReadLimit(16 << 20)
	defer conn.CloseNow()

	ctx := r.Context()
	// 1. 读 hello
	_, data, err := conn.Read(ctx)
	if err != nil {
		log.Printf("ws read hello: %v", err)
		return
	}
	env, err := wire.Decode(data)
	if err != nil || env.Type != wire.TypeHello {
		log.Printf("ws expected hello, got %v err=%v", env.Type, err)
		return
	}

	// 2. 回 welcome（2 秒上报一次流量便于 E2E 快速观测 PeakUpBps/PeakDownBps）
	welcome := wire.Welcome{
		NodeID:               1,
		NodeName:             "pk3-node",
		ServerTime:           time.Now().Unix(),
		HeartbeatIntervalSec: 10,
		TrafficIntervalSec:   2,
	}
	if err := m.writeJSON(ctx, conn, wire.TypeWelcome, "", welcome); err != nil {
		log.Printf("ws write welcome: %v", err)
		return
	}

	m.mu.Lock()
	m.conn = conn
	m.mu.Unlock()
	log.Printf("agent connected")

	defer func() {
		m.mu.Lock()
		if m.conn == conn {
			m.conn = nil
		}
		m.mu.Unlock()
		log.Printf("agent disconnected")
	}()

	for {
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return
		}
		e, err := wire.Decode(msg)
		if err != nil {
			continue
		}
		switch e.Type {
		case wire.TypeConfigResult:
			res, err := wire.DecodeData[wire.ConfigResult](e)
			if err != nil {
				continue
			}
			m.mu.Lock()
			if res.OK {
				m.appliedRev = res.Revision
			}
			ch := m.pendingRes[e.ID]
			delete(m.pendingRes, e.ID)
			m.mu.Unlock()
			if ch != nil {
				ch <- res
			}
		case wire.TypeTrafficReport:
			rep, err := wire.DecodeData[wire.TrafficReport](e)
			if err != nil {
				continue
			}
			if rep.Seq > 0 {
				_ = m.writeJSON(ctx, conn, wire.TypeTrafficAck, "", wire.TrafficAck{Seq: rep.Seq})
			}
			if len(rep.Items) > 0 {
				m.mu.Lock()
				m.reports = append(m.reports, trafficRecord{
					Seq:   rep.Seq,
					Time:  rep.Time,
					Items: rep.Items,
				})
				m.mu.Unlock()
			}
		}
	}
}

func (m *mockMaster) handleStatus(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	resp := map[string]any{
		"connected":   m.conn != nil,
		"applied_rev": m.appliedRev,
		"reports":     len(m.reports),
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockMaster) handleTraffic(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	cp := append([]trafficRecord(nil), m.reports...)
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cp)
}

func (m *mockMaster) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var cfg wire.ConfigApply
	if err := json.Unmarshal(body, &cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	reqID := fmt.Sprintf("apply-%d-%d", cfg.Revision, time.Now().UnixNano())
	resCh := make(chan wire.ConfigResult, 1)

	m.mu.Lock()
	conn := m.conn
	if conn != nil {
		m.pendingRes[reqID] = resCh
	}
	m.mu.Unlock()

	if conn == nil {
		http.Error(w, "agent not connected", http.StatusServiceUnavailable)
		return
	}

	if err := m.writeJSON(r.Context(), conn, wire.TypeConfigApply, reqID, cfg); err != nil {
		m.mu.Lock()
		delete(m.pendingRes, reqID)
		m.mu.Unlock()
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	select {
	case res := <-resCh:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	case <-time.After(15 * time.Second):
		m.mu.Lock()
		delete(m.pendingRes, reqID)
		m.mu.Unlock()
		http.Error(w, "timeout waiting for config.result", http.StatusGatewayTimeout)
	}
}

func main() {
	apiAddr := flag.String("api", ":8080", "mock master HTTP/WS listen address")
	payloadAddr := flag.String("payload", ":8081", "payload HTTP server listen address")
	flag.Parse()

	mm := newMockMaster()
	apiMux := http.NewServeMux()
	apiMux.HandleFunc(wire.AgentWSPath, mm.handleWS)
	apiMux.HandleFunc("/admin/status", mm.handleStatus)
	apiMux.HandleFunc("/admin/apply", mm.handleApply)
	apiMux.HandleFunc("/admin/traffic", mm.handleTraffic)

	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte('A' + (i % 26))
	}

	payMux := http.NewServeMux()
	payMux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		if n <= 0 {
			n = 2_500_000
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		rem := n
		for rem > 0 {
			sz := len(chunk)
			if sz > rem {
				sz = rem
			}
			nw, err := w.Write(chunk[:sz])
			rem -= nw
			if err != nil {
				return
			}
		}
	})
	payMux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		flusher, _ := w.(http.Flusher)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	})

	go func() {
		log.Printf("payload server listening on %s", *payloadAddr)
		if err := http.ListenAndServe(*payloadAddr, payMux); err != nil {
			log.Fatalf("payload server: %v", err)
		}
	}()

	log.Printf("mock master listening on %s", *apiAddr)
	if err := http.ListenAndServe(*apiAddr, apiMux); err != nil {
		log.Fatalf("mock master: %v", err)
	}
}
