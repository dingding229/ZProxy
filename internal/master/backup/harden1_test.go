package backup

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"zproxy/internal/master/safehttp"
)

func TestHarden1WebDAVRejectsDowngrade(t *testing.T) {
	var hits, secureHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureHits.Add(1)
		if _, _, ok := r.BasicAuth(); !ok {
			t.Error("expected Basic authentication on TLS request")
		}
		if r.URL.Path == "/demo" {
			http.Redirect(w, r, "/next", http.StatusTemporaryRedirect)
			return
		}
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	}))
	defer tls.Close()
	client, err := newWebDAVClient(RemoteSettings{Endpoint: tls.URL, AccessKey: "Demo", SecretKey: "Demo", AllowPrivateIP: true})
	if err != nil {
		t.Fatal(err)
	}
	client.httpCli.Transport = tls.Client().Transport
	body, _, err := client.Get(t.Context(), "demo")
	if body != nil {
		body.Close()
	}
	if !errors.Is(err, safehttp.ErrInvalidScheme) || hits.Load() != 0 || secureHits.Load() != 2 {
		t.Fatalf("downgrade: err=%v plaintext requests=%d TLS requests=%d", err, hits.Load(), secureHits.Load())
	}
}
