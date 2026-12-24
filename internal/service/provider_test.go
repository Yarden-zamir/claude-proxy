package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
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
		case "expose":
			_ = encoder.Encode(map[string]any{
				"id":   request.ID,
				"type": "reply",
				"ok":   true,
				"data": nil,
			})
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

func newTestService(t *testing.T, sockPath string) (*Service, string) {
	t.Helper()
	t.Setenv("KITSHN_PLUGINS_SOCKET", sockPath)
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte("synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(dataDir, filepath.Join(dataDir, "kitshn"))
	if err != nil {
		t.Fatal(err)
	}
	s.clientPath = filepath.Join(dataDir, "synthetic-claude", "settings.json")
	s.listen = func(string, string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	return s, dataDir
}

func TestProviderSeedsItsPlacementOnceAndWithdrawsAnOldAddress(t *testing.T) {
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
			cfg := fakeDaemonConfig{initUnsupported: test.unsupported}
			if test.existing {
				cfg.savedState = json.RawMessage(`{"machine":{}}`)
			}
			if test.race {
				cfg.initRace = json.RawMessage(`{"machine":{}}`)
			}
			sockPath, events := startFakeDaemon(t, cfg)
			s, dataDir := newTestService(t, sockPath)
			seed := filepath.Join(dataDir, "initial-placement.json")
			if err := os.WriteFile(seed, []byte(`{"enabled":true,"proxyPort":2}`), 0600); err != nil {
				t.Fatal(err)
			}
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
			seeded, withdrew := false, false
			for ready := false; !ready; {
				select {
				case event := <-events:
					switch event.Type {
					case "state-set":
						seeded = true
						var parts placement.Parts
						state, err := placement.State{}, json.Unmarshal(event.Blob, &parts)
						if err == nil {
							state, err = placement.Parse(parts)
						}
						if err != nil || !state.Enabled || state.ProxyPort != 2 {
							t.Fatal("initial placement changed before reaching Kitshn")
						}
					case "expose":
						if event.Exposures != 0 {
							t.Fatal("the proxy published an address")
						}
						withdrew = true
					case "call-op":
						ready = true
					}
				case <-ctx.Done():
					t.Fatal("the card was never created")
				}
			}
			if !withdrew || seeded == test.existing {
				t.Fatalf("withdrew %v, seeded %v", withdrew, seeded)
			}
			_, seedErr := os.Stat(seed)
			if test.unsupported && seedErr != nil || !test.unsupported && !errors.Is(seedErr, os.ErrNotExist) {
				t.Fatal("bootstrap file did not match conditional initialization outcome")
			}
		})
	}
}

func TestAnOldRoleKeepsTheConnectionAndLastGoodPlacement(t *testing.T) {
	recovered, _ := json.Marshal(placement.Parts{Machine: json.RawMessage(`{"enabled":true,"proxyPort":3}`)})
	sockPath, events := startFakeDaemon(t, fakeDaemonConfig{
		savedState:    json.RawMessage(`{"machine":{"enabled":true,"role":"publish","proxyPort":2}}`),
		recoveryState: recovered,
	})
	s, _ := newTestService(t, sockPath)
	defer s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.apply(ctx, placement.Parts{Machine: json.RawMessage(`{"enabled":true,"proxyPort":1}`)}, "test-machine-123"); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- s.connected(ctx) }()
	registers := 0
	for cards := 0; cards < 2; {
		select {
		case event := <-events:
			switch event.Type {
			case "register":
				registers++
			case "call-op":
				cards++
			}
		case <-ctx.Done():
			t.Fatal("the proxy did not recover from an old role on the same connection")
		}
	}
	cancel()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if registers != 1 || !s.lastState.Enabled || s.lastState.ProxyPort != 3 {
		t.Fatalf("%d registrations, placement %+v", registers, s.lastState)
	}
}
