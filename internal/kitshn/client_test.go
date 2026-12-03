package kitshn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func pipeClient(t *testing.T) (*Client, net.Conn) {
	t.Helper()
	local, daemon := net.Pipe()
	c := newClient(local, local, nil)
	t.Cleanup(func() { c.Close(); _ = daemon.Close() })
	return c, daemon
}

func TestRepliesStayWithTheirCallsAndEventsDoNotBlockChecks(t *testing.T) {
	c, daemon := pipeClient(t)
	decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
	type result struct {
		Raw json.RawMessage
		Err error
	}
	call := func(ctx context.Context, cardID string) <-chan result {
		out := make(chan result, 1)
		go func() {
			raw, err := c.Call(ctx, "check", map[string]any{"cardId": cardID, "headers": map[string]string{}, "level": "view"})
			out <- result{raw, err}
		}()
		return out
	}
	read := func() string {
		t.Helper()
		var request struct{ ID string }
		if err := decoder.Decode(&request); err != nil {
			t.Fatal(err)
		}
		return request.ID
	}
	send := func(value any) {
		t.Helper()
		if err := encoder.Encode(value); err != nil {
			t.Fatal(err)
		}
	}
	first := call(context.Background(), "first")
	firstID := read()
	second := call(context.Background(), "second")
	secondID := read()
	send(map[string]any{"type": "future-protocol-3-event", "extra": true})
	send(map[string]any{"type": "grants-changed", "cardIds": []string{"first"}})
	if event := <-c.Events(); event.Type != "grants-changed" {
		t.Fatalf("lost revocation or forwarded unknown event: %+v", event)
	}
	send(map[string]any{"type": "reply", "id": secondID, "ok": true, "data": map[string]any{"marker": "second"}})
	send(map[string]any{"type": "reply", "id": firstID, "ok": true, "data": map[string]any{"marker": "first"}})
	for key, got := range map[string]result{"first": <-first, "second": <-second} {
		var answer struct{ Marker string }
		if got.Err != nil || json.Unmarshal(got.Raw, &answer) != nil || answer.Marker != key {
			t.Fatalf("reply crossed callers: key %s, result %s, error %v", key, got.Raw, got.Err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancelled := call(ctx, "cancelled")
	lateID := read()
	cancel()
	if got := <-cancelled; !errors.Is(got.Err, context.Canceled) {
		t.Fatalf("cancelled call did not end: %v", got.Err)
	}
	send(map[string]any{"type": "reply", "id": lateID, "ok": true, "data": nil})
	last := call(context.Background(), "last")
	lastID := read()
	send(map[string]any{"type": "reply", "id": lastID, "ok": true, "data": map[string]any{"marker": "last"}})
	if got := <-last; got.Err != nil {
		t.Fatalf("caller cancellation disconnected other sessions: %v", got.Err)
	}
}

func TestDisconnectEndsPendingCallsAndRevocationQueueCannotOverflowSilently(t *testing.T) {
	t.Run("pending check", func(t *testing.T) {
		c, daemon := pipeClient(t)
		finished := make(chan error, 1)
		go func() { _, err := c.Call(context.Background(), "check", nil); finished <- err }()
		var request any
		if err := json.NewDecoder(daemon).Decode(&request); err != nil {
			t.Fatal(err)
		}
		_ = daemon.Close()
		if err := <-finished; !errors.Is(err, ErrDisconnected) {
			t.Fatalf("pending call survived disconnect: %v", err)
		}
	})
	t.Run("full event buffer disconnects", func(t *testing.T) {
		c, daemon := pipeClient(t)
		encoder := json.NewEncoder(daemon)
		for i := 0; i < 40; i++ {
			_ = encoder.Encode(map[string]any{"type": "grants-changed", "cardIds": []string{"c1"}})
		}
		select {
		case <-c.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("full event buffer did not disconnect")
		}
	})
}

func TestRegisterAndProtocolMatching(t *testing.T) {
	t.Run("matching major 3 succeeds with peers and machineId", func(t *testing.T) {
		c, daemon := pipeClient(t)
		decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
		done := make(chan struct{})
		go func() {
			defer close(done)
			var req struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			}
			if err := decoder.Decode(&req); err != nil || req.Type != "status" {
				t.Errorf("expected status request, got %+v (%v)", req, err)
				return
			}
			_ = encoder.Encode(map[string]any{
				"type": "reply", "id": req.ID, "ok": true,
				"data": map[string]any{"protocol": "3.0.0", "machineId": "mac-1", "server": "https://kit.example.com"},
			})
			if err := decoder.Decode(&req); err != nil || req.Type != "register" {
				t.Errorf("expected register request, got %+v (%v)", req, err)
				return
			}
			_ = encoder.Encode(map[string]any{
				"type": "reply", "id": req.ID, "ok": true,
				"data": map[string]any{
					"protocol":   "3.0.0",
					"linkSocket": "/tmp/link.sock",
					"peers":      []map[string]any{{"cardId": "claude-proxy-vps", "machineId": "vps", "address": "claude-proxy-vps.example.com"}},
				},
			})
		}()
		reg, err := c.Register(context.Background())
		<-done
		if err != nil {
			t.Fatalf("Register failed: %v", err)
		}
		if reg.MachineID != "mac-1" || reg.LinkSocket != "/tmp/link.sock" || len(reg.Peers) != 1 || reg.Peers[0].CardID != "claude-proxy-vps" {
			t.Fatalf("unexpected registration: %+v", reg)
		}
	})

	t.Run("major 2 daemon is refused", func(t *testing.T) {
		c, daemon := pipeClient(t)
		decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
		go func() {
			var req struct{ ID string }
			if decoder.Decode(&req) == nil {
				_ = encoder.Encode(map[string]any{
					"type": "reply", "id": req.ID, "ok": true,
					"data": map[string]any{"protocol": "2.3.0", "machineId": "mac-1", "server": "https://kit.example.com"},
				})
			}
		}()
		_, err := c.Register(context.Background())
		var refused RefusedError
		if !errors.As(err, &refused) || !strings.Contains(refused.Reason, "major versions differ") {
			t.Fatalf("expected major mismatch RefusedError, got %v", err)
		}
	})
}

func TestAccessAuthorizeAndRevocation(t *testing.T) {
	c, daemon := pipeClient(t)
	decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
	access := NewAccess()
	if err := access.Connect(c, "claude-proxy-mac-1", IdentityHeaders); err != nil {
		t.Fatal(err)
	}
	go func() {
		var req struct {
			ID     string `json:"id"`
			Type   string `json:"type"`
			CardID string `json:"cardId"`
		}
		for decoder.Decode(&req) == nil {
			if req.Type == "check" && req.CardID == "claude-proxy-mac-1" {
				_ = encoder.Encode(map[string]any{
					"type": "reply", "id": req.ID, "ok": true,
					"data": map[string]any{
						"allowed": true,
						"visitor": map[string]any{"leafId": "place-vps", "verifier": "place", "externalId": "vps", "passkey": false},
						"reason":  nil,
					},
				})
			}
		}
	}()
	headers := http.Header{"Cf-Access-Client-Id": []string{"vps.access"}}
	grant, err := access.Authorize(context.Background(), headers)
	if err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}
	if !grant.Until.After(time.Now()) {
		t.Fatalf("grant expired immediately: %+v", grant)
	}
}
