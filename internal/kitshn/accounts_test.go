package kitshn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRegisterManifestGatesFieldsByDaemonProtocol(t *testing.T) {
	manifest := Manifest{
		Ops: []OpSpec{{Name: "claude-proxy.login", Mode: "session", Level: "control"}},
		Issues: []IssueDecl{{
			Kind:            "claude-proxy.pool_empty",
			Label:           "No healthy accounts",
			DefaultSeverity: "critical",
		}},
		AuthOrigins: []string{"https://claude.ai"},
	}

	for _, tc := range []struct {
		name           string
		daemonProtocol string
		wantExtras     bool
	}{
		{name: "protocol 4.8 sends issues and authOrigins", daemonProtocol: "4.8.0", wantExtras: true},
		{name: "protocol 4.6 sends issues and authOrigins", daemonProtocol: "4.6.0", wantExtras: true},
		{name: "protocol 4.5 omits issues and authOrigins", daemonProtocol: "4.5.0", wantExtras: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, daemon := pipeClient(t)
			dec, enc := json.NewDecoder(daemon), json.NewEncoder(daemon)
			var gotRegister map[string]any
			done := make(chan struct{})
			go func() {
				defer close(done)
				var req map[string]any
				if dec.Decode(&req) != nil || req["type"] != "status" {
					return
				}
				_ = enc.Encode(map[string]any{
					"type": "reply", "id": req["id"], "ok": true,
					"data": map[string]any{"protocol": tc.daemonProtocol, "machineId": "m1", "server": "https://kit.example"},
				})
				if dec.Decode(&gotRegister) != nil {
					return
				}
				_ = enc.Encode(map[string]any{
					"type": "reply", "id": gotRegister["id"], "ok": true,
					"data": map[string]any{"protocol": tc.daemonProtocol, "linkSocket": "/tmp/link.sock", "peers": []any{}},
				})
			}()
			if _, err := c.RegisterManifest(context.Background(), manifest); err != nil {
				t.Fatalf("RegisterManifest failed: %v", err)
			}
			<-done
			_, hasIssues := gotRegister["issues"]
			_, hasOrigins := gotRegister["authOrigins"]
			if hasIssues != tc.wantExtras || hasOrigins != tc.wantExtras {
				t.Fatalf("register extras mismatch (issues=%v, authOrigins=%v), want %v", hasIssues, hasOrigins, tc.wantExtras)
			}
		})
	}
}

func TestSessionFramesAndCloseContract(t *testing.T) {
	c, daemon := pipeClient(t)
	dec, enc := json.NewDecoder(daemon), json.NewEncoder(daemon)

	cardID := "card-1"
	if err := enc.Encode(map[string]any{
		"type":    "session-open",
		"session": 7,
		"op":      "claude-proxy.login",
		"cardId":  cardID,
		"caller":  map[string]any{"leafId": "owner", "verifier": "person", "externalId": "owner@example"},
		"input":   map[string]any{"cardId": cardID, "slotId": "claude"},
	}); err != nil {
		t.Fatal(err)
	}

	var session *SessionHandle
	select {
	case session = <-c.Sessions():
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive session-open")
	}
	if session.ID != 7 || session.Op != "claude-proxy.login" || session.CardID == nil || *session.CardID != cardID {
		t.Fatalf("unexpected session metadata: %+v", session)
	}

	// Send stdin frame from daemon to plugin.
	stdinRaw := EncodeFrame(ChannelStdin, 0, []byte(`{"kind":"callback","value":"http://localhost:54545/callback?code=abc&state=xyz"}`+"\n"))
	if err := enc.Encode(map[string]any{
		"type":    "session-frame",
		"session": 7,
		"frame":   base64.StdEncoding.EncodeToString(stdinRaw),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-session.Incoming():
		if frame.Channel != ChannelStdin || frame.Stream != 0 || !strings.Contains(string(frame.Payload), `"callback"`) {
			t.Fatalf("unexpected incoming frame: %+v", frame)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive session-frame")
	}

	// Send stdout, exit, and clean close from plugin to daemon.
	sent := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := session.SendStdout(ctx, []byte(`{"kind":"done"}`+"\n"))
		if err == nil {
			err = session.SendExit(ctx, 0, "")
		}
		if err == nil {
			err = session.Close(ctx, "")
		}
		sent <- err
	}()

	var frameMsg struct {
		Type    string `json:"type"`
		Session int    `json:"session"`
		Frame   string `json:"frame"`
	}
	if err := dec.Decode(&frameMsg); err != nil || frameMsg.Type != "session-frame" || frameMsg.Session != 7 {
		t.Fatalf("expected stdout session-frame, got %+v (%v)", frameMsg, err)
	}
	rawOut, _ := base64.StdEncoding.DecodeString(frameMsg.Frame)
	decodedOut, err := DecodeFrame(rawOut)
	if err != nil || decodedOut.Channel != ChannelStdout || string(decodedOut.Payload) != "{\"kind\":\"done\"}\n" {
		t.Fatalf("unexpected stdout frame: %+v (%v)", decodedOut, err)
	}

	if err := dec.Decode(&frameMsg); err != nil || frameMsg.Type != "session-frame" {
		t.Fatalf("expected exit session-frame, got %+v (%v)", frameMsg, err)
	}
	rawExit, _ := base64.StdEncoding.DecodeString(frameMsg.Frame)
	decodedExit, err := DecodeFrame(rawExit)
	if err != nil || decodedExit.Channel != ChannelExit {
		t.Fatalf("unexpected exit frame: %+v (%v)", decodedExit, err)
	}

	// Close must carry explicit `"error": null` to satisfy daemon schema `Schema.NullOr(Text)`.
	var closeMsg map[string]any
	if err := dec.Decode(&closeMsg); err != nil {
		t.Fatal(err)
	}
	if closeMsg["type"] != "session-close" || closeMsg["session"] != float64(7) {
		t.Fatalf("unexpected session-close: %+v", closeMsg)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	val, present := closeMsg["error"]
	if !present || val != nil {
		t.Fatalf("session-close must include explicit error: null, got present=%v val=%#v", present, val)
	}
}

func TestReportCardIssuesSanitizesCapsAndClears(t *testing.T) {
	c, daemon := pipeClient(t)
	dec, enc := json.NewDecoder(daemon), json.NewEncoder(daemon)

	captured := make(chan map[string]any, 2)
	go func() {
		for {
			var req map[string]any
			if dec.Decode(&req) != nil {
				return
			}
			captured <- req
			_ = enc.Encode(map[string]any{"type": "reply", "id": req["id"], "ok": true, "data": nil})
		}
	}()

	longDetail := strings.Repeat("a", 250) + "\n\tbad"
	var issues []CardIssue
	for i := 0; i < 10; i++ {
		issues = append(issues, CardIssue{
			Kind:     "accounts.error",
			Severity: "warning",
			SlotID:   "claude",
			Since:    1700000000000,
			Detail:   longDetail,
		})
	}
	if err := c.ReportCardIssues(context.Background(), "card-1", issues); err != nil {
		t.Fatal(err)
	}
	// Clearing with nil must encode `[]`, never `null`.
	if err := c.ReportCardIssues(context.Background(), "card-1", nil); err != nil {
		t.Fatal(err)
	}
	if len(captured) != 2 {
		t.Fatalf("expected 2 card-issue calls, got %d", len(captured))
	}
	first, second := <-captured, <-captured
	firstIssues := first["issues"].([]any)
	if len(firstIssues) != MaxCardIssuesPerCard {
		t.Fatalf("expected capped %d issues, got %d", MaxCardIssuesPerCard, len(firstIssues))
	}
	detail := firstIssues[0].(map[string]any)["detail"].(string)
	if len(detail) > MaxCardIssueDetailRunes || strings.ContainsAny(detail, "\n\t") {
		t.Fatalf("detail was not sanitized/capped: len=%d %q", len(detail), detail)
	}
	secondIssues, ok := second["issues"].([]any)
	if !ok || len(secondIssues) != 0 {
		t.Fatalf("nil issues did not encode as empty array: %#v", second["issues"])
	}
}

func TestAccessAuthorizeAttestedAndRevocationWatch(t *testing.T) {
	c, daemon := pipeClient(t)
	dec, enc := json.NewDecoder(daemon), json.NewEncoder(daemon)
	access := NewAccess()
	if err := access.Connect(c, "card-1", IdentityHeaders); err != nil {
		t.Fatal(err)
	}

	type checkReq struct {
		ID      string            `json:"id"`
		Type    string            `json:"type"`
		CardID  string            `json:"cardId"`
		Level   string            `json:"level"`
		Op      string            `json:"op"`
		Attest  string            `json:"attest"`
		Headers map[string]string `json:"headers"`
	}
	requests := make(chan checkReq, 8)
	answers := make(chan map[string]any, 8)
	go func() {
		for {
			var req checkReq
			if dec.Decode(&req) != nil {
				return
			}
			requests <- req
			var ans map[string]any
			select {
			case ans = <-answers:
			case <-c.Done():
				return
			}
			_ = enc.Encode(map[string]any{"type": "reply", "id": req.ID, "ok": true, "data": ans})
		}
	}()

	// Absent header returns present=false without calling daemon.
	if _, present, err := access.AuthorizeAttested(context.Background(), http.Header{}); present || err != nil {
		t.Fatalf("absent header should return present=false, err=nil; got present=%v err=%v", present, err)
	}
	// Non-claude and malformed slot IDs fail closed without calling daemon.
	for _, badSlot := range []string{"Bad-Slot", "claude_work", "codex"} {
		if _, present, err := access.AuthorizeAttested(context.Background(), http.Header{
			AttestHeader:      {"tok"},
			AccountSlotHeader: {badSlot},
		}); !present || !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("slot %q should fail closed: present=%v err=%v", badSlot, present, err)
		}
	}
	// Default / explicit `claude` slot survives recheck.
	answers <- map[string]any{
		"allowed": true,
		"visitor": map[string]any{"verifier": "place", "externalId": "m1/t3:thread-1", "passkey": false},
		"reason":  nil,
	}
	hdrs := http.Header{
		AttestHeader:      {"signed-attest-token"},
		AccountSlotHeader: {"claude"},
	}
	grant, present, err := access.AuthorizeAttested(context.Background(), hdrs)
	if !present || err != nil {
		t.Fatalf("valid attested request failed: present=%v err=%v", present, err)
	}
	req := <-requests
	if req.Type != "check" || req.CardID != "card-1" || req.Level != "use" || req.Op != "accounts.use.claude" || req.Attest != "signed-attest-token" {
		t.Fatalf("unexpected check request: %+v", req)
	}
	grant.StripIdentity(hdrs)
	if hdrs.Get(AttestHeader) != "" || hdrs.Get(AccountSlotHeader) != "" {
		t.Fatalf("StripIdentity leaked attestation headers: %+v", hdrs)
	}

	// Revocation via grants-changed cancels Watch immediately via CheckAccountUse recheck.
	lost := make(chan struct{})
	go access.Watch(context.Background(), grant, func() { close(lost) })
	access.Changed(c)
	answers <- map[string]any{"allowed": false, "visitor": nil, "reason": "paused"}
	recheck := <-requests
	if recheck.Op != "accounts.use.claude" || recheck.Attest != "signed-attest-token" {
		t.Fatalf("Watch did not recheck attested grant: %+v", recheck)
	}
	select {
	case <-lost:
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not cancel revoked attested stream")
	}
}

func TestAttestationRefusals(t *testing.T) {
	a := NewAccess()
	for _, headers := range []http.Header{
		{AttestHeader: {"one", "two"}},
		{AttestHeader: {strings.Repeat("x", maxAttestBytes+1)}},
		{AttestHeader: {"one"}, AccountSlotHeader: {""}},
		{AttestHeader: {"one"}, AccountSlotHeader: {"claude", "codex"}},
	} {
		if _, present, err := a.AuthorizeAttested(context.Background(), headers); !present || !errors.Is(err, ErrAccessDenied) {
			t.Fatal("ambiguous request reached check")
		}
	}
	c, daemon := pipeClient(t)
	if err := a.Connect(c, "fixture", IdentityHeaders); err != nil {
		t.Fatal(err)
	}
	go func() {
		dec, enc := json.NewDecoder(daemon), json.NewEncoder(daemon)
		for {
			var req struct{ ID string }
			if dec.Decode(&req) != nil {
				return
			}
			result := CheckResult{Allowed: true, Visitor: &Visitor{Verifier: "person"}}
			if enc.Encode(map[string]any{"type": "reply", "id": req.ID, "ok": true, "data": result}) != nil {
				return
			}
		}
	}()
	if _, _, err := a.AuthorizeAttested(context.Background(), http.Header{AttestHeader: {"one"}}); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("accepted person as attested caller")
	}
}

func TestSessionDisconnectStopsOpenHandles(t *testing.T) {
	for _, peerClose := range []bool{false, true} {
		c, daemon := pipeClient(t)
		enc := json.NewEncoder(daemon)
		if err := enc.Encode(map[string]any{"type": "session-open", "session": 1, "op": "claude-proxy.login"}); err != nil {
			t.Fatal(err)
		}
		handle := <-c.Sessions()
		if peerClose {
			if err := enc.Encode(map[string]any{"type": "session-close", "session": 1}); err != nil {
				t.Fatal(err)
			}
		} else {
			c.Close()
		}
		select {
		case <-handle.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("session stayed open")
		}
		if err := handle.SendKeepalive(context.Background()); !errors.Is(err, ErrDisconnected) {
			t.Fatal("sent a frame after close")
		}
	}
}
