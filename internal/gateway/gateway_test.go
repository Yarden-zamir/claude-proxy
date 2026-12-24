package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

var onlyClaudeAccounts = true

const testKey = "synthetic-client-key"

func start(t *testing.T, core http.Handler, access attestedAccess) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(core)
	t.Cleanup(upstream.Close)
	return startAt(t, upstream.URL, access)
}

func startAt(t *testing.T, core string, access attestedAccess) *httptest.Server {
	t.Helper()
	saved := networkWaits
	networkWaits = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	t.Cleanup(func() { networkWaits = saved })
	path := filepath.Join(t.TempDir(), "client-key")
	if err := os.WriteFile(path, []byte(testKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{Listen: "127.0.0.1:1", LocalURL: core, KeyFile: path}, access)
	if err != nil {
		t.Fatal(err)
	}
	g.OnlyClaude = func(context.Context) bool { return onlyClaudeAccounts }
	server := httptest.NewServer(g)
	t.Cleanup(server.Close)
	return server
}

// online sets whether the machine reaches a provider again.
func online(t *testing.T, answer func(host, address string) bool) {
	t.Helper()
	saved := reachable
	reachable = func(_ context.Context, host, address string) bool { return answer(host, address) }
	t.Cleanup(func() { reachable = saved })
}

func call(t *testing.T, server *httptest.Server, method, path, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	request, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Api-Key", testKey)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(raw), response.Header
}

func TestConfigAcceptsOnlyLoopback(t *testing.T) {
	good := Config{Listen: "127.0.0.1:1", LocalURL: "http://127.0.0.1:2", KeyFile: filepath.Join(t.TempDir(), "key")}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Listen = "0.0.0.0:1" },
		func(c *Config) { c.LocalURL = "http://10.0.0.1:2" },
		func(c *Config) { c.LocalURL = "http://localhost:2" },
		func(c *Config) { c.LocalURL = "https://127.0.0.1:2" },
		func(c *Config) { c.LocalURL = "http://user@127.0.0.1:2" },
		func(c *Config) { c.KeyFile = "relative" },
	} {
		bad := good
		change(&bad)
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestOnlyModelCallsOfAnyProviderPass(t *testing.T) {
	server := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "core") }), nil)
	for _, test := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/v1/models", 200}, {"GET", "/v1/models/claude-x", 200}, {"GET", "/v1beta/models", 200},
		{"POST", "/v1/messages", 200}, {"POST", "/v1/messages/count_tokens", 200},
		{"POST", "/v1/chat/completions", 200}, {"POST", "/v1/responses", 200},
		{"POST", "/v1beta/models/gemini-x:streamGenerateContent", 200},
		{"GET", "/v8/management/credentials", 404}, {"DELETE", "/v8/management/credentials", 404},
		{"GET", "/v0/management/auth-files", 404}, {"GET", "/v1/models/../../v8/management/credentials", 404},
		{"GET", "/v1/models/%2e%2e", 404}, {"POST", "/v1beta/models/a%2fb", 404}, {"PUT", "/v1/messages", 404},
	} {
		if got, _, _ := call(t, server, test.method, test.path, "{}", nil); got != test.want {
			t.Errorf("%s %s = %d, want %d", test.method, test.path, got, test.want)
		}
	}
}

func TestCallerKeyAndForwardedHeaders(t *testing.T) {
	var seen http.Header
	server := start(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }), nil)
	if got, _, _ := call(t, server, "GET", "/v1/models", "", map[string]string{"X-Api-Key": "wrong", "Authorization": "Bearer " + testKey}); got != 401 {
		t.Fatalf("a wrong key passed: %d", got)
	}
	call(t, server, "GET", "/v1/models", "", map[string]string{
		"Authorization": "Bearer own-claude-login", "Cookie": "a=b", "Cf-Access-Jwt-Assertion": "x", "X-Forwarded-For": "1.2.3.4", "Anthropic-Version": "v",
	})
	if seen.Get("X-Api-Key") != testKey || seen.Get("Anthropic-Version") != "v" {
		t.Fatalf("the core lost a header it needs: %v", seen)
	}
	for _, name := range []string{"Authorization", "Cookie", "Cf-Access-Jwt-Assertion", "X-Forwarded-For"} {
		if seen.Get(name) != "" {
			t.Errorf("%s reached the core", name)
		}
	}
}

// The first text is what CLIProxyAPI 8.1.35 answered during a change of VPN.
var unreachedAnswers = []string{
	`{"error":{"message":"Post \"https://api.anthropic.com/v1/messages?beta=true\": claude tls: dial upstream: dial tcp: lookup api.anthropic.com: no such host"}}`,
	`{"error":"dial tcp: lookup api.anthropic.com on 10.0.0.1:53: read udp 10.0.0.2:5->10.0.0.1:53: i/o timeout"}`,
	`{"error":"dial tcp 160.79.104.10:443: connect: network is unreachable"}`,
	`{"error":"dial tcp 160.79.104.10:443: i/o timeout"}`,
}

func TestWaitsUntilTheNetworkReturnsThenSendsOnce(t *testing.T) {
	for _, answer := range unreachedAnswers {
		var tries, looks atomic.Int32
		online(t, func(host, address string) bool {
			if host != "api.anthropic.com" && address != "160.79.104.10:443" {
				t.Errorf("looked for %q %q", host, address)
			}
			return looks.Add(1) == 3
		})
		server := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if string(body) != "prompt" {
				t.Errorf("a new try lost the request: %q", body)
			}
			if tries.Add(1) == 1 {
				w.WriteHeader(500)
				_, _ = io.WriteString(w, answer)
				return
			}
			_, _ = io.WriteString(w, "answer")
		}), nil)
		if status, body, _ := call(t, server, "POST", "/v1/messages", "prompt", nil); status != 200 || body != "answer" || tries.Load() != 2 {
			t.Errorf("%d %q after %d tries of %s", status, body, tries.Load(), answer)
		}
	}
}

// The core tries several accounts and names only the last failure, so an earlier try may have arrived.
func TestSendsAtMostTwiceWhateverTheCoreSays(t *testing.T) {
	for back, want := range map[bool]int32{false: 1, true: 2} {
		var tries atomic.Int32
		online(t, func(string, string) bool { return back })
		server := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tries.Add(1)
			w.WriteHeader(500)
			_, _ = io.WriteString(w, unreachedAnswers[0])
		}), nil)
		status, body, headers := call(t, server, "POST", "/v1/messages", "prompt", nil)
		if tries.Load() != want {
			t.Errorf("network back %v: sent %d times", back, tries.Load())
		}
		if status != 503 || headers.Get("Retry-After") == "" || !strings.Contains(body, "cannot look up api.anthropic.com") || !strings.Contains(body, `"type":"error"`) {
			t.Errorf("unclear answer: %d %v %s", status, headers, body)
		}
	}
}

// Each of these may have reached the provider, so a second try could spend the prompt twice.
func TestNeverSendsAgainWhatMayHaveArrived(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"provider error": func(w http.ResponseWriter) {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"error":"overloaded"}`)
		},
		"reset after sending": func(w http.ResponseWriter) {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"error":"read tcp 10.0.0.2:5->160.79.104.10:443: connection reset by peer"}`)
		},
		"limit": func(w http.ResponseWriter) {
			w.WriteHeader(429)
			_, _ = io.WriteString(w, unreachedAnswers[0])
		},
		"stream": func(w http.ResponseWriter) { _, _ = io.WriteString(w, "event: error\ndata: "+unreachedAnswers[0]) },
	} {
		var tries atomic.Int32
		recorder := httptest.NewRecorder()
		answer(recorder)
		server := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tries.Add(1); answer(w) }), nil)
		status, body, _ := call(t, server, "POST", "/v1/messages", "prompt", nil)
		if tries.Load() != 1 || status != recorder.Code || body != recorder.Body.String() {
			t.Errorf("%s: %d tries, answered %d %q", name, tries.Load(), status, body)
		}
	}
	// The core takes the request and dies: it may have passed it on.
	var tries atomic.Int32
	server := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tries.Add(1)
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}), nil)
	if status, _, _ := call(t, server, "POST", "/v1/messages", "prompt", nil); status != 502 || tries.Load() != 1 {
		t.Errorf("a broken connection gave %d after %d tries", status, tries.Load())
	}
}

func TestWaitsForACoreThatRestarts(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	server := startAt(t, "http://"+address, nil)
	if status, body, _ := call(t, server, "POST", "/v1/messages", "prompt", nil); status != 502 || !strings.Contains(body, "not running") {
		t.Fatalf("a stopped core gave %d %s", status, body)
	}
	networkWaits[0] = 300 * time.Millisecond
	server = startAt(t, "http://"+address, nil)
	core := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "back") })}
	defer core.Close()
	time.AfterFunc(5*time.Millisecond, func() {
		if again, err := net.Listen("tcp", address); err == nil {
			_ = core.Serve(again)
		}
	})
	if status, body, _ := call(t, server, "POST", "/v1/messages", "prompt", nil); status != 200 || body != "back" {
		t.Fatalf("the request did not wait for the core: %d %s", status, body)
	}
}

func TestACancelledCallerStopsTheWait(t *testing.T) {
	var tries atomic.Int32
	p := &patient{waits: []time.Duration{time.Hour}, next: roundTrip(func(*http.Request) (*http.Response, error) {
		tries.Add(1)
		return nil, &net.OpError{Op: "dial", Err: errors.New("refused")}
	})}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	request, _ := http.NewRequestWithContext(ctx, "POST", "http://127.0.0.1:1/", strings.NewReader("x"))
	if _, err := p.RoundTrip(request); !errors.Is(err, context.Canceled) || tries.Load() != 1 {
		t.Fatalf("%v after %d tries", err, tries.Load())
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestARequestTooLargeToKeepPassesOnce(t *testing.T) {
	size, tries := int64(0), 0
	p := &patient{waits: []time.Duration{0}, next: roundTrip(func(r *http.Request) (*http.Response, error) {
		tries++
		size, _ = io.Copy(io.Discard, r.Body)
		return nil, &net.OpError{Op: "dial", Err: errors.New("refused")}
	})}
	request, _ := http.NewRequest("POST", "http://127.0.0.1:1/", bytes.NewReader(make([]byte, maxReplay+10)))
	if _, err := p.RoundTrip(request); err == nil || size != maxReplay+10 || tries != 1 {
		t.Fatalf("size %d, tries %d, err %v", size, tries, err)
	}
}

func TestStreamsArriveAsTheyAreSent(t *testing.T) {
	release := make(chan struct{})
	server := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		<-release
	}), nil)
	defer close(release)
	request, _ := http.NewRequest("POST", server.URL+"/v1/messages", strings.NewReader("x"))
	request.Header.Set("X-Api-Key", testKey)
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	first := make([]byte, 5)
	if _, err := io.ReadFull(response.Body, first); err != nil || string(first) != "first" {
		t.Fatalf("the stream was held back: %q %v", first, err)
	}
}

type fakeAccess struct {
	err     error
	revoked chan struct{}
}

func (f fakeAccess) AuthorizeAttested(context.Context, http.Header) (kitshn.Grant, bool, error) {
	return kitshn.Grant{}, true, f.err
}

func (f fakeAccess) Watch(ctx context.Context, _ kitshn.Grant, lost context.CancelFunc) {
	select {
	case <-f.revoked:
		lost()
	case <-ctx.Done():
	}
}

func TestAnAttestedCallerReachesOnlyClaudeModels(t *testing.T) {
	var body string
	core := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		if r.Header.Get(kitshn.AttestHeader) != "" || r.Header.Get("X-Api-Key") != testKey {
			t.Error("the core got the wrong identity")
		}
	})
	attested := map[string]string{kitshn.AttestHeader: "token", "X-Api-Key": "unused"}
	server := start(t, core, fakeAccess{})
	for _, test := range []struct {
		path, body string
		want       int
	}{
		{"/v1/messages", `{"model":"claude-opus-5-6","stream":true}`, 200},
		{"/v1/messages", `{"model":"gpt-6"}`, 403},
		{"/v1/messages", `{"model":"claude-x","model":"gpt-6"}`, 403},
		{"/v1/messages", `{"model":"claude-x","Model":"gpt-6"}`, 403},
		{"/v1/messages", `{}`, 403},
		{"/v1/messages", `[]`, 403},
		{"/v1/responses", `{"model":"claude-x"}`, 403},
	} {
		body = ""
		if got, _, _ := call(t, server, "POST", test.path, test.body, attested); got != test.want || (got == 200) != (body == test.body) {
			t.Errorf("%s %s = %d, core got %q", test.path, test.body, got, body)
		}
	}
	onlyClaudeAccounts = false
	if got, _, _ := call(t, server, "POST", "/v1/messages", `{"model":"claude-x"}`, attested); got != 403 {
		t.Errorf("an attested caller could spend another provider: %d", got)
	}
	onlyClaudeAccounts = true
	if got, _, _ := call(t, start(t, core, fakeAccess{err: kitshn.ErrAccessDenied}), "GET", "/v1/models", "", attested); got != 403 {
		t.Errorf("a refused caller got %d", got)
	}
	// A valid key does not rescue a caller that also presents an attestation.
	if got, _, _ := call(t, start(t, core, nil), "GET", "/v1/models", "", map[string]string{kitshn.AttestHeader: "token"}); got != 503 {
		t.Errorf("an attestation without kitshn got %d", got)
	}
}

func TestLosingAccessEndsTheStream(t *testing.T) {
	access := fakeAccess{revoked: make(chan struct{})}
	ended := make(chan struct{})
	server := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		close(access.revoked)
		<-r.Context().Done()
		close(ended)
	}), access)
	request, _ := http.NewRequest("GET", server.URL+"/v1/models", nil)
	request.Header.Set(kitshn.AttestHeader, "token")
	if response, err := http.DefaultClient.Do(request); err == nil {
		_, _ = io.ReadAll(response.Body)
		_ = response.Body.Close()
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived its access")
	}
}
