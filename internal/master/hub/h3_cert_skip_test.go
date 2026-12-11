package hub_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type toggleCertResolver struct {
	fail atomic.Bool
}

func (r *toggleCertResolver) ResolveInboundSettings(_ context.Context, protocol string, raw json.RawMessage) (json.RawMessage, error) {
	if protocol == wire.ProtoAnyTLS && r.fail.Load() {
		return nil, errors.New("cert 999 expired or missing")
	}
	return raw, nil
}

func TestHubCertSkipSurfacesErrorAndDedupEvent(t *testing.T) {
	resolver := &toggleCertResolver{}
	resolver.fail.Store(true)

	h, st, node, token := openTestHub(t, hub.WithCertResolver(resolver))
	ctx := context.Background()

	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "good-socks", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create good inbound: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "bad-anytls", Protocol: wire.ProtoAnyTLS,
		Listen: "::", Port: 8443, SettingsJSON: `{}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create bad inbound: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 手动握手，检查首次 config.apply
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

	// welcome
	if _, _, err := conn.Read(dctx); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	// 初始 config.apply 必须正常下发（只含 good-socks）
	_, rawApply, err := conn.Read(dctx)
	if err != nil {
		t.Fatalf("read initial config.apply (must not be blocked by broken cert): %v", err)
	}
	env, err := wire.Decode(rawApply)
	if err != nil || env.Type != wire.TypeConfigApply {
		t.Fatalf("expected config.apply, got type=%s err=%v", env.Type, err)
	}
	var apply wire.ConfigApply
	if err := json.Unmarshal(env.Data, &apply); err != nil {
		t.Fatalf("unmarshal apply: %v", err)
	}
	if len(apply.Inbounds) != 1 || apply.Inbounds[0].Tag != "good-socks" {
		t.Fatalf("expected only good-socks in initial apply, got %+v", apply.Inbounds)
	}

	// Agent 上报 config.result{OK: true}（针对下发的健康入站），主控 Status 仍应体现被跳过的 bad-anytls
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

	// 重复触发 NotifyConfigChanged，事件应去重（只写入 1 条 inbound.cert_skipped）
	h.NotifyConfigChanged(node.ID)
	if _, _, err := conn.Read(dctx); err != nil {
		t.Fatalf("read second config.apply: %v", err)
	}
	events, _, err := st.ListEvents(ctx, store.EventFilter{Limit: 20})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var certSkipCount int
	for _, ev := range events {
		if ev.Type == "inbound.cert_skipped" {
			certSkipCount++
		}
	}
	if certSkipCount != 1 {
		t.Fatalf("expected 1 deduplicated inbound.cert_skipped event, got %d (events=%+v)", certSkipCount, events)
	}

	// 证书修复后重新下发，两个入站都应恢复，且 Status 变为 OK
	resolver.fail.Store(false)
	h.NotifyConfigChanged(node.ID)
	_, rawApply2, err := conn.Read(dctx)
	if err != nil {
		t.Fatalf("read recovered config.apply: %v", err)
	}
	env2, _ := wire.Decode(rawApply2)
	var apply2 wire.ConfigApply
	_ = json.Unmarshal(env2.Data, &apply2)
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
