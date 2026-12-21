package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/testsocket"
)

func attestedDaemon(t *testing.T) (*kitshn.Access, func()) {
	t.Helper()
	client, conn := testsocket.Pair(t, context.Background())
	access := kitshn.NewAccess()
	if err := access.Connect(client, "test-card", kitshn.IdentityHeaders); err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	go func() {
		dec, enc := json.NewDecoder(conn), json.NewEncoder(conn)
		for {
			var req struct {
				ID, Type, CardID, Level, Op, Attest string
				Headers                             map[string]string
			}
			if dec.Decode(&req) != nil {
				return
			}
			if req.Type != "check" || req.CardID != "test-card" || req.Level != "use" || req.Headers == nil || len(req.Headers) > 0 {
				t.Error("wrong attested check or leaked caller headers")
			}
			allowed := !revoked.Load() && req.Attest == "default" && req.Op == "accounts.use.claude"
			result := kitshn.CheckResult{Allowed: allowed, Visitor: &kitshn.Visitor{Verifier: "place"}}
			if enc.Encode(map[string]any{"type": "reply", "id": req.ID, "ok": true, "data": result}) != nil {
				return
			}
		}
	}()
	return access, func() { revoked.Store(true); access.Changed(client) }
}

func TestAttestedGateway(t *testing.T) {
	for _, mode := range []string{"router", "guard"} {
		t.Run(mode, func(t *testing.T) {
			access, revoke := attestedDaemon(t)
			var calls atomic.Int32
			cancelled := make(chan struct{}, 1)
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				for _, key := range []string{kitshn.AttestHeader, kitshn.AccountSlotHeader, "Authorization", "Cf-Access-Jwt-Assertion", "Cookie"} {
					if len(r.Header.Values(key)) != 0 {
						t.Errorf("forwarded %s", key)
					}
				}
				if keys := r.Header.Values("X-Api-Key"); len(keys) != 1 || keys[0] != syntheticKey {
					t.Error("wrong local key")
				}
				if r.URL.Path == "/v1/messages" {
					io.WriteString(w, "first")
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
						cancelled <- struct{}{}
					case <-time.After(5 * time.Second):
					}
				}
			}))
			defer core.Close()
			config := Config{Mode: mode, Listen: "127.0.0.1:0", LocalURL: core.URL}
			var handler http.Handler
			var err error
			if mode == "guard" {
				handler, err = NewPublisher(config, keyFile(t), access)
			} else {
				config.KeyFile = keyFile(t)
				handler, err = NewWithAccess(config, access)
			}
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(handler)
			defer server.Close()
			client := http.Client{Timeout: 4 * time.Second}
			call := func(path, token, slot string, mixed bool, want int) *http.Response {
				t.Helper()
				method := http.MethodGet
				if path == "/v1/messages" {
					method = http.MethodPost
				}
				req, _ := http.NewRequest(method, server.URL+path, nil)
				req.Header.Set(kitshn.AttestHeader, token)
				if slot != "" {
					req.Header.Set(kitshn.AccountSlotHeader, slot)
				}
				if mixed {
					req.Header.Set("Cf-Access-Jwt-Assertion", "accepted-by-daemon")
					req.Header.Set("Cookie", "fixture=private")
					req.Header.Set("Authorization", "Bearer "+syntheticKey)
					req.Header.Set("X-Api-Key", syntheticKey)
					if slot != "" {
						req.Header.Add("X-Api-Key", "extraneous")
					}
				}
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				if res.StatusCode != want {
					res.Body.Close()
					t.Fatalf("%s status %d, want %d", path, res.StatusCode, want)
				}
				return res
			}
			for _, path := range []string{"/", "/v1/messages"} {
				for _, bad := range []string{"invalid", ""} {
					call(path, bad, "", true, 403).Body.Close()
				}
				for _, badSlot := range []string{"codex", "claude_work"} {
					call(path, "default", badSlot, true, 403).Body.Close()
				}
			}
			call("/v0/management/auth-files", "default", "", false, 404).Body.Close()
			if calls.Load() != 0 {
				t.Fatal("refusal reached core")
			}
			call("/", "default", "", false, 200).Body.Close()
			if mode == "guard" && calls.Load() != 0 {
				t.Fatal("guard health reached core")
			}
			call("/v1/models", "default", "", false, 200).Body.Close()
			before := calls.Load()
			res := call("/v1/messages", "default", "claude", true, 200)
			defer res.Body.Close()
			first := make([]byte, 5)
			if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != "first" {
				t.Fatalf("stream did not start: %v", err)
			}
			revoke()
			select {
			case <-cancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("revocation did not stop core stream")
			}
			if calls.Load() != before+1 {
				t.Fatal("revoked request replayed")
			}
		})
	}
}

func TestRouterAttestedStaysLocalWithHealthyPeer(t *testing.T) {
	access, _ := attestedDaemon(t)
	var peerPosts, localPosts atomic.Int32
	socket := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			peerPosts.Add(1)
		}
		_, _ = io.WriteString(w, "peer")
	}))
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			localPosts.Add(1)
		}
		_, _ = io.WriteString(w, "local")
	}))
	defer local.Close()

	g, err := NewWithAccess(Config{
		Mode:             "router",
		Listen:           "127.0.0.1:0",
		LocalURL:         local.URL,
		KeyFile:          keyFile(t),
		LinkSocket:       socket,
		PreferredMachine: "publisher-123",
	}, access)
	if err != nil {
		t.Fatal(err)
	}
	g.Probe(context.Background())
	if !g.primaryHealthy() {
		t.Fatal("probe did not mark peer healthy")
	}
	router := httptest.NewServer(g)
	defer router.Close()

	req, _ := http.NewRequest(http.MethodPost, router.URL+"/v1/messages", nil)
	req.Header.Set(kitshn.AttestHeader, "default")
	res, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(body) != "local" || localPosts.Load() != 1 || peerPosts.Load() != 0 {
		t.Fatalf("attested router did not stay local: status=%d body=%q local=%d peer=%d", res.StatusCode, body, localPosts.Load(), peerPosts.Load())
	}
}

func TestRouterAttestationRequiresDaemon(t *testing.T) {
	g, err := NewWithAccess(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: "http://127.0.0.1:1", KeyFile: keyFile(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Api-Key", syntheticKey)
	req.Header.Set(kitshn.AttestHeader, "invalid")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != 503 {
		t.Fatalf("status %d", rec.Code)
	}
}
