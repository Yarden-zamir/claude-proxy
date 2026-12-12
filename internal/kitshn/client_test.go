package kitshn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"reflect"
	"strconv"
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
	send(map[string]any{"type": "future-protocol-4-event", "extra": true})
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
				"data": map[string]any{"protocol": "4.0.0", "machineId": "mac-1", "server": "https://kit.example.com"},
			})
			if err := decoder.Decode(&req); err != nil || req.Type != "register" {
				t.Errorf("expected register request, got %+v (%v)", req, err)
				return
			}
			_ = encoder.Encode(map[string]any{
				"type": "reply", "id": req.ID, "ok": true,
				"data": map[string]any{
					"protocol":   "4.0.0",
					"linkSocket": "/tmp/link.sock",
					"peers":      []map[string]any{{"cardId": "claude-proxy-vps", "machineId": "vps", "address": "claude-proxy-vps.example.com"}},
				},
			})
		}()
		reg, err := c.Register(context.Background(), nil)
		<-done
		if err != nil {
			t.Fatalf("Register failed: %v", err)
		}
		if reg.MachineID != "mac-1" || reg.LinkSocket != "/tmp/link.sock" || len(reg.Peers) != 1 || reg.Peers[0].CardID != "claude-proxy-vps" {
			t.Fatalf("unexpected registration: %+v", reg)
		}
	})

	t.Run("major 3 daemon is refused", func(t *testing.T) {
		c, daemon := pipeClient(t)
		decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
		go func() {
			var req struct{ ID string }
			if decoder.Decode(&req) == nil {
				_ = encoder.Encode(map[string]any{
					"type": "reply", "id": req.ID, "ok": true,
					"data": map[string]any{"protocol": "3.1.0", "machineId": "mac-1", "server": "https://kit.example.com"},
				})
			}
		}()
		_, err := c.Register(context.Background(), nil)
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

type opRequest struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Op        string         `json:"op"`
	Input     map[string]any `json:"input"`
	Exposures []struct {
		CardID string `json:"cardId"`
	} `json:"exposures"`
}

// fakeCards answers call-op and expose like daemon v3 with a kitshn that holds the cards in cards.
func fakeCards(t *testing.T, daemon net.Conn, cards map[string]bool) <-chan opRequest {
	t.Helper()
	requests := make(chan opRequest, 16)
	go func() {
		decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
		for {
			var request opRequest
			if decoder.Decode(&request) != nil {
				return
			}
			requests <- request
			reply := map[string]any{"type": "reply", "id": request.ID, "ok": true, "data": nil}
			switch request.Op {
			case "card.create":
				cards["8be8e13b-0000-4000-8000-000000000001"] = true
				reply["data"] = map[string]any{"cardId": "8be8e13b-0000-4000-8000-000000000001", "changeId": "c1"}
			case "card.set_capability":
				if id, _ := request.Input["cardId"].(string); !cards[id] {
					reply = map[string]any{"type": "reply", "id": request.ID, "ok": false, "error": "card.set_capability: No card " + id + ".", "code": "not-found"}
				}
			}
			_ = encoder.Encode(reply)
		}
	}()
	return requests
}

// publish runs the publish steps of the service: EnsureCard, then Expose with the returned card ID.
func publish(c *Client, cardID string) (string, error) {
	body := EndpointConfig("online", EndpointHostname("https://kit.example.com", "mac-1"))
	cardID, err := c.EnsureCard(context.Background(), cardID, "mac-1", body)
	if err != nil {
		return cardID, err
	}
	return cardID, c.Expose(context.Background(), cardID, "mac-1", "https://kit.example.com", 8318)
}

func TestPublishCreatesOneCardAndExposesItsGeneratedID(t *testing.T) {
	c, daemon := pipeClient(t)
	cards := map[string]bool{}
	requests := fakeCards(t, daemon, cards)
	const created = "8be8e13b-0000-4000-8000-000000000001"

	cardID, err := publish(c, "")
	if err != nil || cardID != created {
		t.Fatalf("first publish: card %q, error %v", cardID, err)
	}
	create := <-requests
	expectedConfig := map[string]any{"address": "claude-proxy-mac-1.example.com", "status": "online"}
	if create.Op != "card.create" || create.Input["name"] != "Claude proxy" || !reflect.DeepEqual(create.Input["capabilities"], map[string]any{Capability: expectedConfig}) || create.Input["roomId"] != "private" || create.Input["placeId"] != "mac-1" {
		t.Fatalf("card.create input does not match the v3 schema: %+v", create.Input)
	}
	for _, field := range []string{"id", "public", "kind", "body"} {
		if _, ok := create.Input[field]; ok {
			t.Fatalf("card.create sent %q, which v3 does not take", field)
		}
	}
	if expose := <-requests; expose.Type != "expose" || len(expose.Exposures) != 1 || expose.Exposures[0].CardID != created {
		t.Fatalf("expose did not name the created card: %+v", expose)
	}

	cardID, err = publish(c, created)
	if err != nil || cardID != created {
		t.Fatalf("second publish: card %q, error %v", cardID, err)
	}
	set := <-requests
	if set.Op != "card.set_capability" || set.Input["cardId"] != created || set.Input["capability"] != Capability || !reflect.DeepEqual(set.Input["config"], expectedConfig) || len(set.Input) != 3 {
		t.Fatalf("second publish did not update the card with data: %+v", set)
	}
	if expose := <-requests; expose.Type != "expose" || expose.Exposures[0].CardID != created {
		t.Fatalf("second publish created another card or exposed another ID: %+v", expose)
	}

	if err := c.Withdraw(context.Background()); err != nil {
		t.Fatal(err)
	}
	if expose := <-requests; expose.Type != "expose" || len(expose.Exposures) != 0 {
		t.Fatalf("withdraw kept an exposure: %+v", expose)
	}
}

func TestPublishCreatesANewCardWhenTheOwnerDeletedTheOldOne(t *testing.T) {
	c, daemon := pipeClient(t)
	requests := fakeCards(t, daemon, map[string]bool{})
	cardID, err := c.EnsureCard(context.Background(), "deleted-card", "mac-1", EndpointConfig("client", ""))
	if err != nil || cardID != "8be8e13b-0000-4000-8000-000000000001" {
		t.Fatalf("publish: card %q, error %v", cardID, err)
	}
	if first, second := <-requests, <-requests; first.Op != "card.set_capability" || second.Op != "card.create" {
		t.Fatalf("expected set_capability then create, got %s then %s", first.Op, second.Op)
	}
}

func TestOpFramesReachOpsAndRepliesAreResultFrames(t *testing.T) {
	c, daemon := pipeClient(t)
	decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
	go func() {
		_ = encoder.Encode(map[string]any{
			"type": "op", "id": "d1", "op": "claude-proxy.deploy", "cardId": "card-1",
			"caller": map[string]any{"leafId": "repo-1", "verifier": "repo", "externalId": "owner/repo"},
			"input":  map[string]any{"cardId": "card-1"},
		})
	}()
	var op Op
	select {
	case op = <-c.Ops():
	case <-time.After(2 * time.Second):
		t.Fatal("op frame never reached Ops")
	}
	if op.ID != "d1" || op.Op != "claude-proxy.deploy" || op.CardID == nil || *op.CardID != "card-1" || op.Caller.Verifier != "repo" || !strings.Contains(string(op.Input), "card-1") {
		t.Fatalf("op decoded wrongly: %+v", op)
	}
	type result struct {
		Type, ID, Error string
		OK              bool
		Data            json.RawMessage
	}
	read := func() result {
		var got result
		if err := decoder.Decode(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	// net.Pipe has no buffer: Reply returns only after the daemon side has read the frame.
	replied := make(chan error, 1)
	go func() { replied <- c.Reply(context.Background(), op.ID, map[string]any{"changed": true}, nil) }()
	select {
	case <-replied:
		t.Fatal("Reply returned before its frame was written")
	case <-time.After(50 * time.Millisecond):
	}
	if got := read(); got.Type != "result" || got.ID != "d1" || !got.OK || string(got.Data) != `{"changed":true}` {
		t.Fatalf("ok result frame: %+v", got)
	}
	if err := <-replied; err != nil {
		t.Fatal(err)
	}
	go func() { replied <- c.Reply(context.Background(), "d2", nil, errors.New("synthetic failure")) }()
	if got := read(); got.Type != "result" || got.ID != "d2" || got.OK || got.Error != "synthetic failure" || got.Data != nil {
		t.Fatalf("failed result frame: %+v", got)
	}
	if err := <-replied; err != nil {
		t.Fatal(err)
	}
}

func TestOpsBeyondTheQueueAreAnsweredBusy(t *testing.T) {
	c, daemon := pipeClient(t)
	decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
	go func() {
		for i := 0; i < cap(c.ops)+1; i++ {
			_ = encoder.Encode(map[string]any{"type": "op", "id": "d" + strconv.Itoa(i), "op": "claude-proxy.deploy", "cardId": nil, "caller": map[string]any{}, "input": nil})
		}
	}()
	var got struct {
		Type, ID, Error string
		OK              bool
	}
	if err := decoder.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Type != "result" || got.OK || got.ID != "d"+strconv.Itoa(cap(c.ops)) || !strings.Contains(got.Error, "busy") {
		t.Fatalf("overflowing op was not answered busy: %+v", got)
	}
	select {
	case <-c.Done():
		t.Fatal("a full op queue disconnected the plugin")
	default:
	}
}

func TestRegisterSendsTheOpSpecs(t *testing.T) {
	c, daemon := pipeClient(t)
	decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
	go func() {
		var req struct {
			ID   string          `json:"id"`
			Type string          `json:"type"`
			Ops  json.RawMessage `json:"ops"`
		}
		_ = decoder.Decode(&req)
		_ = encoder.Encode(map[string]any{"type": "reply", "id": req.ID, "ok": true, "data": map[string]any{"protocol": Protocol, "machineId": "mac-1"}})
		_ = decoder.Decode(&req)
		want := `[{"name":"claude-proxy.deploy","mode":"call","level":"control","ask":{"text":"t","secret":["env"]}}]`
		if string(req.Ops) != want {
			t.Errorf("register sent ops %s, want %s", req.Ops, want)
		}
		_ = encoder.Encode(map[string]any{"type": "reply", "id": req.ID, "ok": true, "data": map[string]any{"protocol": Protocol}})
	}()
	ops := []OpSpec{{Name: "claude-proxy.deploy", Mode: "call", Level: "control", Ask: &OpAsk{Text: "t", Secret: []string{"env"}}}}
	if _, err := c.Register(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
}
