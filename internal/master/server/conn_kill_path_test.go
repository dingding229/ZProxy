package server_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestConnUIKillPartial(t *testing.T) {
	srv, _, h := newTestServer(t, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cookies := loginV9BCAdmin(t, srv)
	var ids []int64
	var inbox chan wire.Envelope
	for i := 1; i <= 3; i++ {
		rr := doV9BCJSONReq(t, srv, cookies, "POST", "/api/nodes", map[string]any{"name": fmt.Sprintf("Demo HK %d", i), "address": fmt.Sprintf("203.0.113.%d", i)})
		var n struct {
			Node struct {
				ID int64 `json:"id"`
			} `json:"node"`
			Token string `json:"token"`
		}
		if rr.Code != 201 || json.Unmarshal(rr.Body.Bytes(), &n) != nil {
			t.Fatal(rr.Code)
		}
		ids = append(ids, n.Node.ID)
		if i != 2 {
			_, inbox = connectMockAgent(t, ts.URL, n.Token, nil)
			defer func(ch chan wire.Envelope) {
				timer := time.NewTimer(3 * time.Second)
				defer timer.Stop()
				for {
					select {
					case e := <-ch:
						if e.Type == wire.TypeConnKill {
							v, err := wire.DecodeData[wire.ConnKill](e)
							if err != nil || len(v.IDs) != 1 || v.IDs[0] != "c-1" {
								t.Error("wrong kill")
							}
							return
						}
					case <-timer.C:
						t.Error("missing kill")
						return
					}
				}
			}(inbox)
		}
	}
	// Writing the mock heartbeat does not mean the Hub has processed it yet.
	// The middle hop deliberately stays offline to exercise partial failure.
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for !h.Online(ids[0]) || !h.Online(ids[2]) {
		select {
		case <-poll.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for mock agents: first online=%t, last online=%t", h.Online(ids[0]), h.Online(ids[2]))
		}
	}

	for i, id := range ids {
		rr := doV9BCJSONReq(t, srv, cookies, "POST", fmt.Sprintf("/api/nodes/%d/conns/kill", id), map[string]any{"ids": []string{"c-1"}})
		if rr.Code != []int{200, 409, 200}[i] {
			t.Errorf("hop %d: %d", i, rr.Code)
		}
	}
}
