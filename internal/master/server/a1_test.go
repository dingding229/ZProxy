package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"zproxy/internal/master/store"
)

func TestA1AnyTLSRealityAndSS2022Chacha20API(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	node, _ := st.CreateNodeAtomic(context.Background(), store.CreateNodeAtomicParams{Name: "a1-node", Address: "1.2.3.4", TokenHash: "tok-a1"})

	// 1. 生成 reality keypair 并创建 AnyTLS + REALITY 入站
	kpReq := httptest.NewRequest(http.MethodPost, "/api/inbounds/reality-keypair", strings.NewReader(`{}`))
	kpReq.Header.Set("Content-Type", "application/json")
	kpReq.AddCookie(cookie)
	kpRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(kpRR, kpReq)
	var kp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	_ = json.Unmarshal(kpRR.Body.Bytes(), &kp)

	createAny := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(
		`{"tag":"at-real","protocol":"anytls","port":18443,"settings":{"security":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"`+kp.PrivateKey+`","short_ids":["a1b2"]}}}`,
	))
	createAny.Header.Set("Content-Type", "application/json")
	createAny.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, createAny)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create anytls+reality: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), kp.PublicKey) || !strings.Contains(rr.Body.String(), kp.PrivateKey) {
		t.Fatalf("detail/create should include public_key and private_key: %s", rr.Body.String())
	}

	// 列表不得返回 reality private_key，但返回 public_key
	listReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), nil)
	listReq.AddCookie(cookie)
	listRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRR, listReq)
	if !strings.Contains(listRR.Body.String(), kp.PublicKey) || strings.Contains(listRR.Body.String(), kp.PrivateKey) {
		t.Fatalf("list must include public_key and redact private_key: %s", listRR.Body.String())
	}

	// 2. 创建 2 个用户，再创建 SS2022 chacha20（port=0，范围 21001-21002）
	for _, uname := range []string{"c-alice", "c-bob"} {
		uReq := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"`+uname+`"}`))
		uReq.Header.Set("Content-Type", "application/json")
		uReq.AddCookie(cookie)
		uRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(uRR, uReq)
		if uRR.Code != http.StatusCreated {
			t.Fatalf("create user %s: %d", uname, uRR.Code)
		}
	}

	// AES 带非 0 端口范围必须被拒 -> 400
	badAES := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(
		`{"tag":"ss-bad","protocol":"ss2022","port":18388,"settings":{"method":"2022-blake3-aes-128-gcm","port_range_start":21001,"port_range_end":21005}}`,
	))
	badAES.Header.Set("Content-Type", "application/json")
	badAES.AddCookie(cookie)
	badAESRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badAESRR, badAES)
	if badAESRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for aes with port range, got %d %s", badAESRR.Code, badAESRR.Body.String())
	}

	// chacha20 提交 port=0 合法创建，返回按 port 升序的 user_ports
	chachaReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(
		`{"tag":"ss-chacha","protocol":"ss2022","port":0,"settings":{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":21001,"port_range_end":21002}}`,
	))
	chachaReq.Header.Set("Content-Type", "application/json")
	chachaReq.AddCookie(cookie)
	chachaRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chachaRR, chachaReq)
	if chachaRR.Code != http.StatusCreated {
		t.Fatalf("create ss2022 chacha20: %d %s", chachaRR.Code, chachaRR.Body.String())
	}
	var chachaResp struct {
		ID        int64 `json:"id"`
		Port      int   `json:"port"`
		UserPorts []struct {
			UserID   int64  `json:"user_id"`
			UserName string `json:"user_name"`
			Port     int    `json:"port"`
		} `json:"user_ports"`
	}
	_ = json.Unmarshal(chachaRR.Body.Bytes(), &chachaResp)
	usersAll, _ := st.ListUsers(context.Background())
	var uIDs []int64
	for _, u := range usersAll {
		uIDs = append(uIDs, u.ID)
	}
	a1Plan := mustBindAllSubNodesPlan(t, st, "p-a1", uIDs...)
	getReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", chachaResp.ID), nil)
	getReq.AddCookie(cookie)
	getRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR, getReq)
	_ = json.Unmarshal(getRR.Body.Bytes(), &chachaResp)
	if chachaResp.Port != 0 || len(chachaResp.UserPorts) != 2 || chachaResp.UserPorts[0].Port != 21001 || chachaResp.UserPorts[1].Port != 21002 {
		t.Fatalf("unexpected chacha20 resp: %+v", chachaResp)
	}

	// 范围已满（2/2），再建第 3 个用户并绑定套餐应返回 409 port_range_exhausted
	u3Req := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"c-charlie"}`))
	u3Req.Header.Set("Content-Type", "application/json")
	u3Req.AddCookie(cookie)
	u3RR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(u3RR, u3Req)
	var u3Out struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(u3RR.Body.Bytes(), &u3Out)
	bindReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u3Out.ID), strings.NewReader(fmt.Sprintf(`{"plan_id":%d}`, a1Plan.ID)))
	bindReq.Header.Set("Content-Type", "application/json")
	bindReq.AddCookie(cookie)
	bindRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bindRR, bindReq)
	if bindRR.Code != http.StatusConflict || !strings.Contains(bindRR.Body.String(), "port_range_exhausted") {
		t.Fatalf("expected 409 port_range_exhausted, got %d %s", bindRR.Code, bindRR.Body.String())
	}
}
