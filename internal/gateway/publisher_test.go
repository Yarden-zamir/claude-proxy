package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

type testPublisherAccess struct{ revoked <-chan struct{} }

func (a testPublisherAccess) Authorize(_ context.Context, headers http.Header) (kitshn.Grant, error) {
	if headers.Get("Cf-Access-Jwt-Assertion") != "accepted-by-daemon" {
		return kitshn.Grant{}, kitshn.ErrAccessDenied
	}
	return kitshn.Grant{Until: time.Now().Add(time.Hour)}, nil
}

func (a testPublisherAccess) Watch(ctx context.Context, _ kitshn.Grant, lost context.CancelFunc) {
	select {
	case <-ctx.Done():
	case <-a.revoked:
		lost()
	}
}

func TestPublisherChecksAccessInjectsOnlyItsLocalKeyAndCancelsRevokedStreams(t *testing.T) {
	var calls atomic.Int32
	cancelled := make(chan struct{})
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Api-Key") != syntheticKey || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cf-Access-Jwt-Assertion") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("core received caller credentials or the wrong local key")
		}
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
	}))
	defer core.Close()
	revoked := make(chan struct{})
	publisher, err := NewPublisher(Config{Mode: "guard", Listen: "127.0.0.1:0", LocalURL: core.URL}, keyFile(t), testPublisherAccess{revoked})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(publisher)
	defer server.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	call := func(path, identity string) *http.Response {
		t.Helper()
		method := http.MethodGet
		if path == "/v1/messages" {
			method = http.MethodPost
		}
		req, _ := http.NewRequest(method, server.URL+path, strings.NewReader("synthetic-prompt"))
		req.Header.Set("Cf-Access-Jwt-Assertion", identity)
		req.Header.Set("Authorization", "Bearer caller-key-must-not-reach-core")
		req.Header.Set("X-Api-Key", "caller-key-must-not-reach-core")
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for _, c := range []struct {
		path, identity string
		status         int
	}{
		{"/", "unverified-jwt", http.StatusForbidden},
		{"/v1/messages", "unverified-jwt", http.StatusForbidden},
		{"/v0/management/auth-files", "accepted-by-daemon", http.StatusNotFound},
		{"/", "accepted-by-daemon", http.StatusOK},
	} {
		res := call(c.path, c.identity)
		_ = res.Body.Close()
		if res.StatusCode != c.status {
			t.Fatalf("%s returned %d, want %d", c.path, res.StatusCode, c.status)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthorized, management, or link-health requests reached the core")
	}
	res := call("/v1/messages", "accepted-by-daemon")
	first := make([]byte, 5)
	if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != "first" {
		t.Fatalf("stream did not begin: %q, %v", first, err)
	}
	close(revoked)
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	<-cancelled
	if calls.Load() != 1 {
		t.Fatal("revoked request was replayed")
	}
}
