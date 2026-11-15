package kitshn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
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

func TestRepliesStayWithTheirCallsAndHeartbeatsDoNotBlockChecks(t *testing.T) {
	c, daemon := pipeClient(t)
	decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
	type result struct {
		Raw json.RawMessage
		Err error
	}
	call := func(ctx context.Context, key string) <-chan result {
		out := make(chan result, 1)
		go func() {
			raw, err := c.Call(ctx, "check", map[string]any{"requests": []any{map[string]any{"key": key, "headers": map[string]string{}}}})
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
	send(map[string]any{"type": "ping"})
	send(map[string]any{"type": "future-protocol-2-event", "extra": true})
	send(map[string]any{"type": "grants-changed", "at": 1})
	var pong struct{ Type string }
	if err := decoder.Decode(&pong); err != nil || pong.Type != "pong" {
		t.Fatalf("no heartbeat while calls were pending: %+v, %v", pong, err)
	}
	if event := <-c.Events(); event.Type != "grants-changed" {
		t.Fatalf("lost revocation or forwarded an unknown event: %+v", event)
	}
	send(map[string]any{"id": secondID, "type": "check", "marker": "second"})
	send(map[string]any{"id": firstID, "type": "check", "marker": "first"})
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
	send(map[string]any{"id": lateID, "type": "check"})
	last := call(context.Background(), "last")
	lastID := read()
	send(map[string]any{"id": lastID, "type": "check", "marker": "last"})
	if got := <-last; got.Err != nil {
		t.Fatalf("caller cancellation disconnected other sessions: %v", got.Err)
	}
}

func TestDisconnectEndsPendingCallsAndARevocationQueueCannotOverflowSilently(t *testing.T) {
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
	t.Run("revocation backlog", func(t *testing.T) {
		c, daemon := pipeClient(t)
		encoder := json.NewEncoder(daemon)
		for i := 0; i < 33; i++ {
			if err := encoder.Encode(map[string]any{"type": "grants-changed", "at": i}); err != nil {
				break
			}
		}
		<-c.Done()
	})
}

func TestIdentityReplyMustMatchTheRequestedKey(t *testing.T) {
	c, daemon := pipeClient(t)
	finished := make(chan error, 1)
	go func() {
		_, err := c.Check(context.Background(), map[string]string{"cf-access-jwt-assertion": "synthetic-token"})
		finished <- err
	}()
	var request struct{ ID string }
	if err := json.NewDecoder(daemon).Decode(&request); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(daemon).Encode(map[string]any{
		"id": request.ID, "type": "check",
		"results": []any{map[string]any{"key": "someone-else", "levels": map[string]string{"proxy": "use"}, "until": 9999999999999}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err == nil {
		t.Fatal("accepted another identity's access result")
	}
}

func TestDroppedPublishingResourceIsNotReportedAsSuccess(t *testing.T) {
	c, daemon := pipeClient(t)
	finished := make(chan error, 1)
	go func() { finished <- c.Publish(context.Background(), 18318) }()
	var request struct{ ID string }
	if err := json.NewDecoder(daemon).Decode(&request); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(daemon).Encode(map[string]any{
		"id": request.ID, "type": "upsert", "problems": []any{map[string]string{"reason": "synthetic rejection"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err == nil {
		t.Fatal("a dropped resource was reported as a published endpoint")
	}
}

func TestSilentDaemonEndsPendingCallsEvenWithAnOpenPipe(t *testing.T) {
	c, daemon := pipeClient(t)
	go c.watchdog(80 * time.Millisecond)
	finished := make(chan error, 1)
	go func() { _, err := c.Call(context.Background(), "check", nil); finished <- err }()
	var request any
	if err := json.NewDecoder(daemon).Decode(&request); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if !errors.Is(err, ErrDisconnected) {
			t.Fatalf("silent daemon returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("silent daemon kept a pending check alive")
	}
}

func TestReceivedLinesExtendTheDaemonGracePeriod(t *testing.T) {
	c, daemon := pipeClient(t)
	go c.watchdog(200 * time.Millisecond)
	encoder := json.NewEncoder(daemon)
	for i := 0; i < 6; i++ {
		if err := encoder.Encode(map[string]any{"type": "future-event"}); err != nil {
			t.Fatal(err)
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-c.Done():
			timer.Stop()
			t.Fatal("active daemon was disconnected")
		case <-timer.C:
		}
	}
	select {
	case <-c.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not resume after the daemon went silent")
	}
}

func TestConditionalInitializationPreservesOnlyTheDaemonRefusalReason(t *testing.T) {
	for _, test := range []struct {
		name, replyType, reason, want string
	}{
		{"registration race", "error", "the kind claude-proxy.settings has no desired state (K-709)", "Kitshn refused the request: the kind claude-proxy.settings has no desired state (K-709)"},
		{"empty reason", "error", "", "Kitshn refused the request"},
		{"unexpected reply", "other", "unrelated error field", "Kitshn refused the request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, daemon := pipeClient(t)
			finished := make(chan error, 1)
			go func() {
				_, err := c.InitMachine(context.Background(), json.RawMessage(`{"enabled":true}`))
				finished <- err
			}()
			var request struct{ ID string }
			if err := json.NewDecoder(daemon).Decode(&request); err != nil {
				t.Fatal(err)
			}
			if err := json.NewEncoder(daemon).Encode(map[string]any{
				"id": request.ID, "type": test.replyType, "error": test.reason,
				"unrelated": "synthetic-private-field",
			}); err != nil {
				t.Fatal(err)
			}
			if err := <-finished; err == nil || err.Error() != test.want {
				t.Fatalf("wanted %q, got %v", test.want, err)
			}
		})
	}
}

// K-724, K-725: register names this provider's version, and the running
// daemon's answer decides with the rules of matchProtocol.
func TestRegisterNamesItsProtocolAndTheRunningDaemonDecides(t *testing.T) {
	const accepted, warned, refused, broken = "accepted", "warned", "refused", "broken"
	for _, test := range []struct {
		name   string
		answer map[string]any
		want   string
	}{
		{"daemon before K-724 reads as 2.0.0", map[string]any{}, warned},
		{"same minor", map[string]any{"protocolVersion": Protocol}, accepted},
		{"other patch", map[string]any{"protocolVersion": "2.3.9"}, accepted},
		{"newer minor", map[string]any{"protocolVersion": "2.4.0"}, warned},
		{"newer major", map[string]any{"protocolVersion": "3.0.0"}, refused},
		{"older major", map[string]any{"protocolVersion": "1.9.0"}, refused},
		{"no version", map[string]any{"protocolVersion": "2.3"}, refused},
		{"leading zero", map[string]any{"protocolVersion": "02.3.0"}, refused},
		{"not a string", map[string]any{"protocolVersion": 2}, broken},
		{"daemon refusal", map[string]any{"type": "error", "error": "this daemon speaks kitshn protocol 3.0.0 (K-724)."}, refused},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, daemon := pipeClient(t)
			type result struct {
				registration Registration
				err          error
			}
			finished := make(chan result, 1)
			go func() {
				registration, err := c.Register(context.Background(), "synthetic-instance")
				finished <- result{registration, err}
			}()
			var request struct {
				ID              string
				Protocol        int
				ProtocolVersion string
			}
			if err := json.NewDecoder(daemon).Decode(&request); err != nil {
				t.Fatal(err)
			}
			if request.Protocol != 2 || request.ProtocolVersion != Protocol {
				t.Fatalf("register named protocol %d and protocolVersion %q", request.Protocol, request.ProtocolVersion)
			}
			reply := map[string]any{
				"id": request.ID, "type": "register", "protocol": 2, "graceMs": 60000,
				"machine": map[string]any{"id": "test-machine"}, "problems": []any{},
			}
			for key, value := range test.answer {
				reply[key] = value
			}
			if err := json.NewEncoder(daemon).Encode(reply); err != nil {
				t.Fatal(err)
			}
			got := <-finished
			var refusal RefusedError
			switch {
			case test.want == accepted && (got.err != nil || got.registration.ProtocolWarning != ""):
				t.Fatalf("wanted a silent register, got warning %q and error %v", got.registration.ProtocolWarning, got.err)
			case test.want == warned && (got.err != nil || !strings.Contains(got.registration.ProtocolWarning, Protocol)):
				t.Fatalf("wanted a warning that names %s, got %q and error %v", Protocol, got.registration.ProtocolWarning, got.err)
			case test.want == refused && !errors.As(got.err, &refusal):
				t.Fatalf("wanted a refusal, got %v", got.err)
			case test.want == broken && got.err == nil:
				t.Fatal("accepted a protocolVersion that is not a string")
			}
		})
	}
}
