package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/placement"
	"github.com/Yarden-zamir/claude-proxy/internal/testsocket"
)

type pluginEvent struct {
	Type      string
	Op        string
	Blob      json.RawMessage
	Exposures int
	CardID    string
	ID        string
	OK        bool
	Data      json.RawMessage
	Error     string
}

// fakeCardID is the generated ID that the fake daemon gives the card that card.create makes.
const fakeCardID = "8be8e13b-0000-4000-8000-000000000123"

type fakeDaemonConfig struct {
	savedState      json.RawMessage
	recoveryState   json.RawMessage
	initRace        json.RawMessage
	initUnsupported bool
	// op is sent once as an `op` frame after the first expose, with the card ID that card.create gave.
	op map[string]any
}

func startFakeDaemon(t *testing.T, cfg fakeDaemonConfig) (string, <-chan pluginEvent) {
	t.Helper()
	ln, sockPath := testsocket.Listen(t)
	t.Cleanup(func() { _ = ln.Close() })
	events := make(chan pluginEvent, 64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakePluginConn(conn, cfg, events)
		}
	}()
	return sockPath, events
}

func serveFakePluginConn(conn net.Conn, cfg fakeDaemonConfig, events chan<- pluginEvent) {
	defer conn.Close()
	decoder, encoder := json.NewDecoder(conn), json.NewEncoder(conn)
	sentRecovery, sentOp := false, false
	for {
		var request struct {
			ID        string          `json:"id"`
			Type      string          `json:"type"`
			Op        string          `json:"op"`
			Blob      json.RawMessage `json:"blob"`
			Exposures []struct {
				CardID string `json:"cardId"`
			} `json:"exposures"`
			Headers map[string]string `json:"headers"`
			CardID  string            `json:"cardId"`
			OK      bool              `json:"ok"`
			Data    json.RawMessage   `json:"data"`
			Error   string            `json:"error"`
		}
		if err := decoder.Decode(&request); err != nil {
			return
		}
		event := pluginEvent{
			Type:      request.Type,
			Op:        request.Op,
			Blob:      request.Blob,
			Exposures: len(request.Exposures),
			CardID:    request.CardID,
			ID:        request.ID,
			OK:        request.OK,
			Data:      request.Data,
			Error:     request.Error,
		}
		if len(request.Exposures) > 0 {
			event.CardID = request.Exposures[0].CardID
		}
		events <- event
		switch request.Type {
		case "status":
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": map[string]any{
					"version":     "3.0.0",
					"protocol":    kitshn.Protocol,
					"connected":   true,
					"machineId":   "test-machine-123",
					"server":      "https://kit.example.com",
					"plugins":     []any{},
					"grantsCount": 0,
				},
			})
		case "register":
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": map[string]any{
					"protocol":   kitshn.Protocol,
					"linkSocket": "/tmp/link.sock",
					"peers":      []any{},
				},
			})
			if len(cfg.savedState) > 0 {
				_ = encoder.Encode(map[string]any{
					"type": "state",
					"blob": cfg.savedState,
					"rev":  "1",
				})
			}
		case "state-set":
			if cfg.initUnsupported {
				_ = encoder.Encode(map[string]any{
					"id":    request.ID,
					"type":  "reply",
					"ok":    false,
					"error": "the daemon is not connected to kitshn",
				})
				continue
			}
			if len(cfg.initRace) > 0 {
				_ = encoder.Encode(map[string]any{
					"id":    request.ID,
					"type":  "reply",
					"ok":    false,
					"error": "The state of claude-proxy is at revision 1, not none.",
				})
				_ = encoder.Encode(map[string]any{
					"type": "state",
					"blob": cfg.initRace,
					"rev":  "1",
				})
				continue
			}
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": nil,
			})
			_ = encoder.Encode(map[string]any{
				"type": "state",
				"blob": request.Blob,
				"rev":  "1",
			})
		case "call-op":
			var data any = map[string]any{"changeId": "c1"}
			if request.Op == "card.create" {
				data = map[string]any{"cardId": fakeCardID, "changeId": "c1"}
			}
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": data,
			})
		case "expose":
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": nil,
			})
			if !sentOp && cfg.op != nil {
				sentOp = true
				frame := map[string]any{"type": "op", "id": "d1", "cardId": fakeCardID}
				for key, value := range cfg.op {
					frame[key] = value
				}
				_ = encoder.Encode(frame)
			}
			if !sentRecovery && len(cfg.recoveryState) > 0 {
				sentRecovery = true
				_ = encoder.Encode(map[string]any{
					"type": "state",
					"blob": cfg.recoveryState,
					"rev":  "2",
				})
			}
		case "card-issue":
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": nil,
			})
		case "check":
			allowed := request.Headers["cf-access-jwt-assertion"] == "synthetic-identity" && request.CardID == fakeCardID
			var visitor any
			var reason any = "anonymous"
			if allowed {
				visitor = map[string]any{
					"leafId":     "leaf-1",
					"verifier":   "place",
					"externalId": "peer-machine",
					"passkey":    false,
				}
				reason = nil
			}
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": map[string]any{
					"allowed": allowed,
					"visitor": visitor,
					"reason":  reason,
				},
			})
		}
	}
}

func TestProviderBootstrapsOnceAndUsesTheDaemonForPublishingAccess(t *testing.T) {
	for _, test := range []struct {
		name                        string
		existing, race, unsupported bool
	}{
		{name: "absent"},
		{name: "existing", existing: true},
		{name: "concurrent owner disable", race: true},
		{name: "daemon offline", unsupported: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dataDir := t.TempDir()
			const key = "synthetic-core-key"
			if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte(key), 0600); err != nil {
				t.Fatal(err)
			}
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Api-Key") != key || r.Header.Get("Cf-Access-Jwt-Assertion") != "" {
					t.Error("publisher lost its local key or forwarded a visitor identity")
				}
				_, _ = io.WriteString(w, "synthetic-models")
			}))
			defer core.Close()
			_, portText, _ := net.SplitHostPort(strings.TrimPrefix(core.URL, "http://"))
			port, _ := strconv.Atoi(portText)
			seed, _ := json.Marshal(map[string]any{"enabled": true, "role": "publish", "proxyPort": port})
			if err := os.WriteFile(filepath.Join(dataDir, "initial-placement.json"), seed, 0600); err != nil {
				t.Fatal(err)
			}
			cfg := fakeDaemonConfig{initUnsupported: test.unsupported}
			if test.existing {
				cfg.savedState = json.RawMessage(`{"machine":{}}`)
			}
			if test.race {
				cfg.initRace = json.RawMessage(`{"machine":{}}`)
			}
			sockPath, events := startFakeDaemon(t, cfg)
			t.Setenv("KITSHN_PLUGINS_SOCKET", sockPath)
			s, err := New(dataDir, filepath.Join(dataDir, "kitshn"))
			if err != nil {
				t.Fatal(err)
			}
			s.clientPath = filepath.Join(dataDir, "synthetic-claude", "settings.json")
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			s.listen = func(_, _ string) (net.Listener, error) { return listener, nil }
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			finished := make(chan error, 1)
			go func() { finished <- s.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-finished; err != nil {
					t.Error(err)
				}
			}()
			seeded, ready := false, false
			for !ready {
				select {
				case event := <-events:
					if event.Type == "state-set" {
						seeded = true
						var parts placement.Parts
						if err := json.Unmarshal(event.Blob, &parts); err != nil {
							t.Fatal(err)
						}
						state, err := placement.Parse(parts)
						if err != nil || state.Role != "publish" || state.ProxyPort != port {
							t.Fatal("initial placement changed before reaching Kitshn")
						}
					}
					if event.Type == "expose" {
						if !test.existing && !test.race && !test.unsupported && event.Exposures == 1 {
							if event.CardID != fakeCardID {
								t.Fatalf("expose named card %q, not the created card", event.CardID)
							}
							ready = true
						}
						if (test.existing || test.race || test.unsupported) && event.Exposures == 0 {
							ready = true
						}
					}
				case <-ctx.Done():
					t.Fatal("fixture daemon never applied its placement")
				}
			}
			if seeded == test.existing {
				t.Fatal("installer state overrode Kitshn, or initial state was never sent")
			}
			_, seedErr := os.Stat(filepath.Join(dataDir, "initial-placement.json"))
			if test.unsupported && seedErr != nil || !test.unsupported && !errors.Is(seedErr, os.ErrNotExist) {
				t.Fatal("bootstrap file did not match conditional initialization outcome")
			}
			if !test.existing && !test.race && !test.unsupported {
				if persisted, err := os.ReadFile(filepath.Join(dataDir, cardIDFile)); err != nil || strings.TrimSpace(string(persisted)) != fakeCardID {
					t.Fatalf("created card ID was not persisted: %q, %v", persisted, err)
				}
				for _, identity := range []string{"", "synthetic-identity"} {
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listener.Addr().String()+"/v1/models", nil)
					if identity != "" {
						req.Header.Set("Cf-Access-Jwt-Assertion", identity)
					}
					res, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_ = res.Body.Close()
					want := http.StatusForbidden
					if identity != "" {
						want = http.StatusOK
					}
					if res.StatusCode != want {
						t.Fatalf("publisher access returned %d, want %d", res.StatusCode, want)
					}
				}
			}
		})
	}
}

func TestInvalidSharedRegistrationRetainsTheConnectionAndLastGoodPlacement(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte("synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer core.Close()
	_, text, _ := net.SplitHostPort(strings.TrimPrefix(core.URL, "http://"))
	port, _ := strconv.Atoi(text)
	machine, _ := json.Marshal(map[string]any{"enabled": true, "role": "publish", "proxyPort": port})
	recovered, _ := json.Marshal(map[string]any{"enabled": true, "role": "local", "proxyPort": port})
	savedBlob, _ := json.Marshal(placement.Parts{
		Machine: machine,
		Shared:  json.RawMessage(`{"probeIntervalSeconds":1}`),
	})
	recoveryBlob, _ := json.Marshal(placement.Parts{Machine: recovered})
	sockPath, events := startFakeDaemon(t, fakeDaemonConfig{
		savedState:    savedBlob,
		recoveryState: recoveryBlob,
	})
	t.Setenv("KITSHN_PLUGINS_SOCKET", sockPath)
	s, err := New(dataDir, filepath.Join(dataDir, "kitshn"))
	if err != nil {
		t.Fatal(err)
	}
	s.clientPath = filepath.Join(dataDir, "synthetic-client.json")
	s.listen = func(string, string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	defer s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.apply(ctx, placement.Parts{Machine: machine}, "test-machine-123", ""); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- s.connected(ctx) }()
	defer func() {
		cancel()
		if err := <-finished; err != nil {
			t.Error(err)
		}
	}()
	registers, published := 0, false
	for {
		select {
		case event := <-events:
			switch event.Type {
			case "register":
				registers++
			case "expose":
				if event.Exposures == 1 {
					published = true
				} else if event.Exposures == 0 {
					if !published || registers != 1 {
						t.Fatal("bad shared state disconnected or lost the previous placement")
					}
					return
				}
			}
		case <-ctx.Done():
			t.Fatal("provider did not recover from invalid shared state on the same connection")
		}
	}
}
