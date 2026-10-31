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
		{Mode: "router", Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile, CardID: "site"},
		{Mode: "guard", Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile},
	}
	for _, c := range cases {
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted unsafe config: %+v", c)
		}
	}
}

func TestWindowsControlPipeMustBeLocal(t *testing.T) {
	for _, path := range []string{`\\.\pipe\kitshn-yarden`, `\\.\PIPE\KITSHN-name with spaces`} {
		if !validControlPipe(path) {
			t.Fatalf("rejected local pipe %q", path)
		}
	}
	for _, path := range []string{`\\host\pipe\kitshn-user`, `\\.\pipe\kitshn-`, `\\.\pipe\kitshn-user\other`, `\\.\pipe\other`, "\\\\.\\pipe\\kitshn-user\x01"} {
		if validControlPipe(path) {
			t.Fatalf("accepted invalid control pipe %q", path)
		}
	}
	if runtime.GOOS == "windows" {
		good := Config{Mode: "router", Listen: "127.0.0.1:8317", LocalURL: "http://127.0.0.1:8318", KeyFile: keyFile(t), KitshnControlPipe: `\\.\pipe\kitshn-user`, CardID: "live-mac-proxy"}
		if err := good.Validate(); err != nil {
			t.Fatalf("rejected Windows router: %v", err)
		}
		uid := uint32(1)
		for _, invalid := range []Config{
			{Mode: good.Mode, Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile, KitshnControlPipe: `\\other\pipe\kitshn-user`, CardID: good.CardID},
			{Mode: good.Mode, Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile, KitshnControlPipe: good.KitshnControlPipe},
			{Mode: good.Mode, Listen: good.Listen, LocalURL: good.LocalURL, KeyFile: good.KeyFile, KitshnControlPipe: good.KitshnControlPipe, KitshnUID: &uid, CardID: good.CardID},
		} {
			if err := invalid.Validate(); err == nil {
				t.Fatalf("accepted invalid Windows router: %+v", invalid)
			}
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
	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+syntheticKey)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("valid bearer was refused: %d", w.Code)
	}
}

func TestGuardLimitsPathsAndStripsAccessHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-Access-Client-Id") != "" || r.Header.Get("CF-Access-Client-Secret") != "" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" {
			t.Error("untrusted identity header reached the upstream")
		}
		if r.Header.Get("X-Api-Key") != syntheticKey || r.Header.Get("Cookie") != "session=ok" {
			t.Error("application authentication or cookie was lost")
		}
		w.Header().Add("Set-Cookie", "CF_Authorization=synthetic; Path=/")
		w.Header().Add("Set-Cookie", "app=ok; Path=/")
		_, _ = io.WriteString(w, "upstream")
	}))
	defer upstream.Close()
	g, err := New(Config{Mode: "guard", Listen: "127.0.0.1:0", LocalURL: upstream.URL})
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
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnSocket: socket, KitshnUID: ownUID(), CardID: "live-mac-proxy"})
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
	seen := make(chan string, 2)
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != syntheticKey {
			t.Error("primary did not receive application authentication")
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
		<-release
		_, _ = io.WriteString(w, "two")
	}))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localPosts.Add(1)
		_, _ = io.WriteString(w, "local")
	}))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnSocket: socket, KitshnUID: ownUID(), CardID: "live-mac-proxy"})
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
	if got := <-seen; got != "/site/live-mac-proxy/v1/messages?stream=1:hello" {
		t.Fatalf("primary path and body: %q", got)
	}
	close(release)
	last, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(last) != "two" {
		t.Fatalf("remaining stream: %q", last)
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
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnSocket: socket, KitshnUID: ownUID(), CardID: "live-mac-proxy"})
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
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnSocket: socket, KitshnUID: ownUID(), CardID: "live-mac-proxy"})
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
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnSocket: socket, KitshnUID: ownUID(), CardID: "live-mac-proxy"})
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

func TestProbeRefusesWrongSocketPeerBeforeSendingCredentials(t *testing.T) {
	var reached atomic.Int32
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer local.Close()
	wrongUID := uint32(os.Getuid()) ^ 1
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnSocket: socket, KitshnUID: &wrongUID, CardID: "live-mac-proxy"})
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	if reached.Load() != 0 || g.primaryHealthy() {
		t.Fatal("sent a probe or selected an untrusted local socket")
	}
}
