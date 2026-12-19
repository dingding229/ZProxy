package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"zproxy/internal/master/store"
)

func TestIPListDeleteDuringRefresh(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool
	}{
		{"last_reference", false},
		{"shared_sha", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, st, _, cookie := newIPListTestEnv(t, "")
			t.Cleanup(srv.ipList.Stop)
			ctx := t.Context()
			// 复用测试环境的 ASN 数据，文档保留网段会被名单生成器过滤。
			built, err := srv.ipList.BuildListContent(ctx, store.IPListKindASN, nil, []uint32{13335}, "")
			if err != nil {
				t.Fatal(err)
			}
			started, release := make(chan struct{}), make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-release:
					_, _ = w.Write(built.Body)
				case <-r.Context().Done():
				}
			}))
			defer upstream.Close()
			create := func(name string) store.IPList {
				t.Helper()
				list, err := st.CreateIPList(ctx, store.IPList{
					Name: name, Kind: store.IPListKindURL, URL: upstream.URL, SHA256: built.SHA256,
				})
				if err != nil {
					t.Fatal(err)
				}
				return list
			}
			list := create("Demo HK")
			if tc.shared {
				create("Demo SG")
			}
			if _, err := srv.ipList.Files().Write(built.SHA256, built.Body); err != nil {
				t.Fatal(err)
			}

			// 服务端收到请求时 RefreshListSync 已读库，但还没有拿到正文。
			done := make(chan error, 1)
			go func() {
				_, err := srv.ipList.RefreshListSync(ctx, list.ID, false)
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("refresh ended before fetch: %v", err)
			}
			rr := doAdminJSON(t, srv, cookie, http.MethodDelete, "/api/ip-lists/"+strconv.FormatInt(list.ID, 10), nil)
			afterDelete := srv.ipList.Files().Exists(built.SHA256)
			close(release)
			err = <-done
			if rr.Code != http.StatusNoContent || afterDelete != tc.shared {
				t.Fatalf("delete: status=%d, file exists=%v, want %v", rr.Code, afterDelete, tc.shared)
			}
			if !errors.Is(err, store.ErrNotFound) {
				t.Errorf("refresh: got %v, want ErrNotFound", err)
			}
			if exists := srv.ipList.Files().Exists(built.SHA256); exists != tc.shared {
				t.Errorf("after refresh: file exists=%v, want %v", exists, tc.shared)
			}
		})
	}
}

func TestIPListFetchSuccessMissingRow(t *testing.T) {
	_, st, _, _ := newIPListTestEnv(t, "")
	if err := st.UpdateIPListFetchSuccess(context.Background(), 1, "", 0, 0, store.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("zero-row update: got %v, want ErrNotFound", err)
	}
}

func TestIPListConflictCollectsUnreferencedFile(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	t.Cleanup(srv.ipList.Stop)
	ctx := t.Context()
	const path = "/api/ip-lists"
	for _, name := range []string{"Demo HK", "Demo SG"} {
		rr := doAdminJSON(t, srv, cookie, http.MethodPost, path, map[string]any{
			"name": name, "kind": "asn", "asns": []uint32{13335}, "action": "block",
		})
		if rr.Code != http.StatusCreated {
			t.Fatalf("create %s: status %d", name, rr.Code)
		}
	}
	lists, err := st.ListIPLists(ctx)
	if err != nil || len(lists) != 2 {
		t.Fatalf("list: count=%d, err=%v", len(lists), err)
	}
	candidate, err := srv.ipList.BuildListContent(ctx, store.IPListKindASN, nil, []uint32{15169}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodPost, http.MethodPatch} {
		endpoint := path
		body := map[string]any{"name": lists[0].Name, "asns": []uint32{15169}, "action": "block"}
		if method == http.MethodPost {
			body["kind"] = "asn"
		} else {
			endpoint += "/" + strconv.FormatInt(lists[1].ID, 10)
		}
		rr := doAdminJSON(t, srv, cookie, method, endpoint, body)
		if rr.Code != http.StatusConflict {
			t.Fatalf("%s: status %d, want 409", method, rr.Code)
		}
		if srv.ipList.Files().Exists(candidate.SHA256) || !srv.ipList.Files().Exists(lists[0].SHA256) {
			t.Fatalf("%s: expected only the referenced file to remain", method)
		}
	}
}
