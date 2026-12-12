package manager

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type m35CaptureTransport struct {
	mu       sync.Mutex
	location string
	seenReqs []*http.Request
}

func (tr *m35CaptureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.mu.Lock()
	tr.seenReqs = append(tr.seenReqs, req.Clone(req.Context()))
	idx := len(tr.seenReqs)
	loc := tr.location
	tr.mu.Unlock()

	if idx == 1 {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{loc}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("203.0.113.0/24\n")),
		Request:    req,
	}, nil
}

func TestM35IPListDownloadBlocksCrossOriginPortAndDowngradeRedirects(t *testing.T) {
	const fictionalToken = "fictional-node-token-m35-only-for-test"
	const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cases := []struct {
		name      string
		masterURL string
		redirect  string
		wantAllow bool
	}{
		{
			name:      "different host blocked",
			masterURL: "https://master.example:8443",
			redirect:  "https://attacker.example:8443/steal",
			wantAllow: false,
		},
		{
			name:      "same host different port blocked",
			masterURL: "https://master.example:8443",
			redirect:  "https://master.example:9443/steal",
			wantAllow: false,
		},
		{
			name:      "https to http downgrade blocked",
			masterURL: "https://master.example",
			redirect:  "http://master.example/api/agent/ip-lists/" + sha,
			wantAllow: false,
		},
		{
			name:      "same origin redirect allowed",
			masterURL: "https://master.example:8443",
			redirect:  "https://master.example:8443/dl/ip-lists/" + sha,
			wantAllow: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &m35CaptureTransport{location: tc.redirect}
			m := New(t.TempDir(), nil)
			m.SetIPListDownloadConfig(tc.masterURL, fictionalToken, &http.Client{Transport: tr})

			_, err := m.downloadIPListBody(context.Background(), sha)
			if tc.wantAllow {
				if err != nil {
					t.Fatalf("expected same-origin redirect to succeed, got: %v", err)
				}
				if len(tr.seenReqs) != 2 {
					t.Fatalf("expected 2 requests for same-origin redirect, got %d", len(tr.seenReqs))
				}
				return
			}
			if err == nil {
				t.Fatalf("expected redirect %q to be rejected", tc.redirect)
			}
			// 关键断言：绝不能向重定向目标发出第 2 次请求（更不能携带虚构 Bearer 令牌）
			if len(tr.seenReqs) != 1 {
				t.Fatalf("redirect target must NOT be contacted; got %d requests (2nd auth=%q)",
					len(tr.seenReqs), tr.seenReqs[1].Header.Get("Authorization"))
			}
		})
	}
}
