package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const syntheticKey = "synthetic-proxy-key"

func keyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(syntheticKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func ownUID() *uint32 {
	uid := uint32(os.Getuid())
	return &uid
}

func TestConfigRefusesNonlocalOriginsAndIncompletePrimary(t *testing.T) {
	good := Config{Mode: "router", Listen: "127.0.0.1:8317", LocalURL: "http://127.0.0.1:8318", KeyFile: keyFile(t)}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := []Config{
		{Mode: "router", Listen: "0.0.0.0:8317", LocalURL: good.LocalURL, KeyFile: good.KeyFile},
		{Mode: "router", Listen: good.Listen, LocalURL: "https://127.0.0.1:8318", KeyFile: good.KeyFile},
		{Mode: "router", Listen: good.Listen, LocalURL: "http://example.com:8318", KeyFile: good.KeyFile},
		{Mode: "router", Listen: good.Listen, LocalURL: "http://127.0.0.1:8318/path", KeyFile: good.KeyFile},
		{Mode: "router", Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: "relative-key"},
		{Mode: "router", Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile, PreferredMachine: "site"},
		{Mode: "guard", Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile},
	}
	for _, c := range cases {
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted unsafe config: %+v", c)
		}
	}
	if _, err := New(Config{Mode: "guard", Listen: good.Listen, LocalURL: good.LocalURL}); err == nil {
		t.Fatal("a publishing guard started without Kitshn access checks")
	}
}

func TestWindowsLinkPipeMustBeLocalAndRegistered(t *testing.T) {
	goodPipe := `\\.\pipe\kitshn-yarden-link-0000000000000001`
	for _, path := range []string{goodPipe, `\\.\PIPE\KITSHN-name with spaces-link-abcdef0123456789`} {
		if !validLinkPipe(path) {
			t.Fatalf("rejected local link pipe %q", path)
		}
	}
	for _, path := range []string{`\\host\pipe\kitshn-user-link-0000000000000001`, `\\.\pipe\kitshn-user`, `\\.\pipe\other-link-0000000000000001`, goodPipe + `\other`, goodPipe + "\x01"} {
		if validLinkPipe(path) {
			t.Fatalf("accepted invalid link pipe %q", path)
		}
	}
	if runtime.GOOS == "windows" {
		good := Config{Mode: "router", Listen: "127.0.0.1:8317", LocalURL: "http://127.0.0.1:8318", KeyFile: keyFile(t), LinkSocket: goodPipe, PreferredMachine: "publisher-123"}
		if err := good.Validate(); err != nil {
			t.Fatal(err)
		}
		good.LinkSocket = `\\host\pipe\kitshn-user-link-0000000000000001`
		if err := good.Validate(); err == nil {
			t.Fatal("accepted network pipe")
		}
	}
}

func TestRouterNormalizesAuthenticatedHeaders(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || len(r.Header.Values("X-Api-Key")) != 1 ||
			r.Header.Get("X-Api-Key") != syntheticKey {
			t.Error("router forwarded ambiguous application credentials")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t)})
	if err != nil {
		t.Fatal(err)
	}
	const login = "Bearer synthetic-claude-ai-login"
	cases := []struct {
		name          string
		authorization string
		keys          []string
		want          int
	}{
		{"key as bearer", "Bearer " + syntheticKey, nil, http.StatusNoContent},
		{"key beside a claude.ai login", login, []string{syntheticKey}, http.StatusNoContent},
		{"claude.ai login without key", login, nil, http.StatusUnauthorized},
		{"wrong key beside the key as bearer", "Bearer " + syntheticKey, []string{"synthetic-wrong-key"}, http.StatusUnauthorized},
		{"duplicate keys", "", []string{syntheticKey, "synthetic-wrong-key"}, http.StatusUnauthorized},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/models", nil)
		if c.authorization != "" {
			req.Header.Set("Authorization", c.authorization)
		}
		for _, key := range c.keys {
			req.Header.Add("X-Api-Key", key)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Fatalf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
	}
}

func TestRouterReadsTheCurrentLocalKeyWithoutRestarting(t *testing.T) {
	var expected atomic.Value
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != expected.Load().(string) {
			t.Error("router forwarded a stale client key")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer local.Close()
	path := keyFile(t)
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{syntheticKey, "synthetic-rotated-key"} {
		expected.Store(key)
		if err := os.WriteFile(path, []byte(key+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, candidate := range []string{key, "synthetic-wrong-key", syntheticKey} {
			req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/models", nil)
			req.Header.Set("X-Api-Key", candidate)
			w := httptest.NewRecorder()
			g.ServeHTTP(w, req)
			want := http.StatusUnauthorized
			if candidate == key {
				want = http.StatusNoContent
			}
			if w.Code != want {
				t.Fatalf("key rotation returned %d, want %d", w.Code, want)
			}
		}
	}
}

func TestGuardLimitsPathsAndStripsAccessHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-Access-Client-Id") != "" || r.Header.Get("CF-Access-Client-Secret") != "" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" {
			t.Error("untrusted identity header reached the upstream")
		}
		if r.Header.Get("X-Api-Key") != syntheticKey || r.Header.Get("Cookie") != "" {
			t.Error("application authentication was lost or a cookie escaped")
		}
		w.Header().Add("Set-Cookie", "CF_Authorization=synthetic; Path=/")
		w.Header().Add("Set-Cookie", "app=ok; Path=/")
		_, _ = io.WriteString(w, "upstream")
	}))
	defer upstream.Close()
	g, err := newGateway(Config{Mode: "guard", Listen: "127.0.0.1:0", LocalURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/v1/messages?stream=1", strings.NewReader("hi"))
	req.Header.Set("X-Api-Key", syntheticKey)
	req.Header.Set("CF-Access-Client-Id", "fake-id")
	req.Header.Set("CF-Access-Client-Secret", "fake-secret")
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	req.Header.Set("Forwarded", "for=192.0.2.1")
	req.Header.Set("Cookie", "CF_Authorization=fake; session=ok")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "upstream" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	if got := w.Result().Header.Values("Set-Cookie"); len(got) != 1 || !strings.HasPrefix(got[0], "app=") {
		t.Fatalf("Access cookie reached caller: %v", got)
	}
	for _, path := range []string{"/v0/management", "/v1/models/..", "/v1/models/a/b", "/v1/messages/extra"} {
		w = httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s: got %d", path, w.Code)
		}
	}
}

func unixServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix sockets are not supported on Windows")
	}
	t.Setenv("KITSHN_DAEMON_UID", strconv.Itoa(os.Getuid()))
	// macOS limits the Unix socket path to 103 bytes; os.TempDir is short even when t.TempDir is not.
	dir, err := os.MkdirTemp("", "proxy-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "link.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return path
}

func request(t *testing.T, client *http.Client, url, path, key string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+path, strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Api-Key", key)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRouterFallsBackWhenLinkCannotOpenBeforeRequest(t *testing.T) {
	var primaryPosts atomic.Int32
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			primaryPosts.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	if !g.primaryHealthy() {
		t.Fatal("the initial probe did not find the primary")
	}
	// The probe was good, but the socket disappears before the caller's next request.
	if err := os.Remove(socket); err != nil {
		t.Fatal(err)
	}
	router := httptest.NewServer(g)
	defer router.Close()
	res := request(t, &http.Client{Timeout: 3 * time.Second}, router.URL, "/v1/messages", syntheticKey)
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(body) != "hello" || primaryPosts.Load() != 0 || g.primaryHealthy() {
		t.Fatalf("fallback status %d, body %q, primary calls %d, healthy %v", res.StatusCode, body, primaryPosts.Load(), g.primaryHealthy())
	}
}

func TestRouterStreamsSelectsFallbackAndNeverReplaysAnInterruptedRequest(t *testing.T) {
	var primaryUp, interrupt atomic.Bool
	primaryUp.Store(true)
	var primaryPosts, localPosts atomic.Int32
	release := make(chan struct{})
	streamWritten := make(chan struct{})
	streamRead := make(chan struct{})
	seen := make(chan string, 2)
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" || r.Header.Get("Authorization") != "" {
			t.Error("local application authentication escaped to the Kitshn link")
		}
		if r.Method == http.MethodGet {
			if !primaryUp.Load() {
				http.Error(w, "offline", http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		primaryPosts.Add(1)
		body, _ := io.ReadAll(r.Body)
		seen <- r.URL.RequestURI() + ":" + string(body)
		if interrupt.Load() {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		_, _ = io.WriteString(w, "one")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		if _, err := io.WriteString(w, "two"); err != nil {
			t.Error(err)
			return
		}
		w.(http.Flusher).Flush()
		close(streamWritten)
		// Keep the link open until the client receives the second chunk.
		select {
		case <-streamRead:
		case <-r.Context().Done():
		}
	}))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localPosts.Add(1)
		_, _ = io.WriteString(w, "local")
	}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
	if err != nil {
		t.Fatal(err)
	}
	router := httptest.NewServer(g)
	defer router.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	g.Probe(context.Background())
	res := request(t, client, router.URL, "/v1/messages?stream=1", syntheticKey)
	first := make([]byte, 3)
	if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != "one" {
		t.Fatalf("first stream chunk %q, %v", first, err)
	}
	if got := <-seen; got != "/claude-proxy-publisher-123/v1/messages?stream=1:hello" {
		t.Fatalf("primary path and body: %q", got)
	}
	close(release)
	select {
	case <-streamWritten:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not write the second stream chunk")
	}
	last := make([]byte, 3)
	_, readErr := io.ReadFull(res.Body, last)
	close(streamRead)
	if readErr != nil || string(last) != "two" {
		t.Fatalf("remaining stream: %q, %v", last, readErr)
	}
	remaining, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil || len(remaining) != 0 {
		t.Fatalf("stream did not finish cleanly: %q, %v", remaining, err)
	}
	res = request(t, client, router.URL, "/v1/messages", "wrong")
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", res.StatusCode)
	}
	interrupt.Store(true)
	res = request(t, client, router.URL, "/v1/messages", syntheticKey)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadGateway || primaryPosts.Load() != 2 || localPosts.Load() != 0 {
		t.Fatalf("interrupted request: status %d, primary %d, local %d", res.StatusCode, primaryPosts.Load(), localPosts.Load())
	}
	// The failed request is not replayed; the next request uses the local fallback.
	res = request(t, client, router.URL, "/v1/messages", syntheticKey)
	data, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(data) != "local" || localPosts.Load() != 1 {
		t.Fatalf("fallback: %q, calls %d", data, localPosts.Load())
	}
	interrupt.Store(false)
	primaryUp.Store(false)
	g.Probe(context.Background())
	if g.primaryHealthy() {
		t.Fatal("failed probe marked primary healthy")
	}
	primaryUp.Store(true)
	g.Probe(context.Background())
	if !g.primaryHealthy() {
		t.Fatal("successful probe did not recover primary")
	}
}

func TestLateProbeDoesNotUndoAConnectionFailure(t *testing.T) {
	started := make(chan struct{})
	finish := make(chan struct{})
	var block atomic.Bool
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if block.Load() {
				close(started)
				<-finish
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "local")
	}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	block.Store(true)
	probeDone := make(chan struct{})
	go func() { g.Probe(context.Background()); close(probeDone) }()
	<-started
	router := httptest.NewServer(g)
	defer router.Close()
	res := request(t, &http.Client{Timeout: 3 * time.Second}, router.URL, "/v1/messages", syntheticKey)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("interrupted request got %d", res.StatusCode)
	}
	close(finish)
	<-probeDone
	if g.primaryHealthy() {
		t.Fatal("the late probe undid the more recent failure")
	}
}

func TestCancelledCallerDoesNotMarkThePrimaryUnhealthy(t *testing.T) {
	started := make(chan struct{})
	finished := make(chan struct{})
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		close(started)
		<-r.Context().Done()
	}))
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		g.ServeHTTP(w, r)
	}))
	defer router.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, router.URL+"/v1/messages", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Api-Key", syntheticKey)
	clientDone := make(chan struct{})
	go func() {
		res, _ := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if res != nil {
			_ = res.Body.Close()
		}
		close(clientDone)
	}()
	<-started
	cancel()
	<-clientDone
	<-finished
	if !g.primaryHealthy() {
		t.Fatal("cancelling a caller marked the primary unhealthy")
	}
}

func TestInterruptedResponseIsNotReplayed(t *testing.T) {
	var primaryPosts, localPosts atomic.Int32
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		primaryPosts.Add(1)
		w.Header().Set("Content-Length", "6")
		_, _ = io.WriteString(w, "one")
		w.(http.Flusher).Flush()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		localPosts.Add(1)
		_, _ = io.WriteString(w, "local")
	}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	finished := make(chan struct{})
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		g.ServeHTTP(w, r)
	}))
	defer router.Close()
	res := request(t, &http.Client{Timeout: 3 * time.Second}, router.URL, "/v1/messages", syntheticKey)
	partial, readErr := io.ReadAll(res.Body)
	_ = res.Body.Close()
	<-finished
	if string(partial) != "one" || readErr == nil || primaryPosts.Load() != 1 || localPosts.Load() != 0 {
		t.Fatalf("partial %q, error %v, primary %d, local %d", partial, readErr, primaryPosts.Load(), localPosts.Load())
	}
	if g.primaryHealthy() {
		t.Fatal("the interrupted stream did not mark the primary unhealthy")
	}
}

func TestProbeRefusesWrongSocketPeerBeforeSendingRequest(t *testing.T) {
	var reached atomic.Int32
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer local.Close()
	wrongUID := uint32(os.Getuid()) ^ 1
	t.Setenv("KITSHN_DAEMON_UID", strconv.FormatUint(uint64(wrongUID), 10))
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	if reached.Load() != 0 || g.primaryHealthy() {
		t.Fatal("sent a probe or selected an untrusted local socket")
	}
}

func TestPrimaryLinkFailuresSelectFallbackForTheNextRequestWithoutReplay(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var primaryPosts, localPosts atomic.Int32
			socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if r.Header.Get("Kitshn-Audit-Name") != "proxy-probe" {
						t.Error("probe lacks its History audit name")
					}
					w.WriteHeader(http.StatusOK)
					return
				}
				primaryPosts.Add(1)
				// Drain the POST before closing the Unix connection. An unread body can reset
				// the socket before the router sees the status under test.
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != "hello" {
					t.Errorf("primary POST body = %q, error = %v", body, err)
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "original primary error")
			}))
			local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				localPosts.Add(1)
				_, _ = io.WriteString(w, "local fallback")
			}))
			defer local.Close()
			g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: socket, PreferredMachine: "publisher-123"})
			if err != nil {
				t.Fatal(err)
			}
			g.Probe(context.Background())
			router := httptest.NewServer(g)
			defer router.Close()
			client := &http.Client{Timeout: 3 * time.Second}
			res := request(t, client, router.URL, "/v1/messages", syntheticKey)
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != status || string(body) != "original primary error" || localPosts.Load() != 0 || primaryPosts.Load() != 1 {
				t.Fatalf("primary failure: status=%d body=%q local=%d primary=%d", res.StatusCode, body, localPosts.Load(), primaryPosts.Load())
			}
			res = request(t, client, router.URL, "/v1/messages", syntheticKey)
			body, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK || string(body) != "local fallback" || localPosts.Load() != 1 || primaryPosts.Load() != 1 {
				t.Fatal("the next request did not select the local pool")
			}
		})
	}
}
