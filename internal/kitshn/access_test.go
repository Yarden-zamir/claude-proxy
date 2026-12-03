package kitshn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

type checkedIdentity struct {
	CardID  string
	Level   string
	Headers map[string]string
	Answer  chan map[string]any
}

func accessDaemon(t *testing.T) (*Access, *Client, <-chan checkedIdentity) {
	t.Helper()
	c, daemon := pipeClient(t)
	checks := make(chan checkedIdentity)
	go func() {
		decoder, encoder := json.NewDecoder(daemon), json.NewEncoder(daemon)
		for {
			var request struct {
				ID      string            `json:"id"`
				Type    string            `json:"type"`
				CardID  string            `json:"cardId"`
				Level   string            `json:"level"`
				Headers map[string]string `json:"headers"`
			}
			if decoder.Decode(&request) != nil || request.Type != "check" {
				return
			}
			answer := make(chan map[string]any, 1)
			select {
			case checks <- checkedIdentity{request.CardID, request.Level, request.Headers, answer}:
			case <-c.Done():
				return
			}
			var result map[string]any
			select {
			case result = <-answer:
			case <-c.Done():
				return
			}
			if encoder.Encode(map[string]any{"id": request.ID, "type": "reply", "ok": true, "data": result}) != nil {
				return
			}
		}
	}()
	a := NewAccess()
	if err := a.Connect(c, "claude-proxy-test", []string{"cf-access-jwt-assertion", "cf-connecting-ip"}); err != nil {
		t.Fatal(err)
	}
	return a, c, checks
}

func allowedIdentity() map[string]any {
	return map[string]any{
		"allowed": true,
		"visitor": map[string]any{
			"leafId":     "leaf-1",
			"verifier":   "place",
			"externalId": "mac-1",
			"passkey":    false,
		},
		"reason": nil,
	}
}

func refusedIdentity(reason string) map[string]any {
	return map[string]any{
		"allowed": false,
		"visitor": nil,
		"reason":  reason,
	}
}

func authorize(t *testing.T, a *Access, checks <-chan checkedIdentity, result map[string]any) (Grant, error) {
	t.Helper()
	type answer struct {
		grant Grant
		err   error
	}
	finished := make(chan answer, 1)
	go func() {
		grant, err := a.Authorize(context.Background(), http.Header{"Cf-Access-Jwt-Assertion": {"synthetic-token"}, "X-Api-Key": {"must-stay-local"}})
		finished <- answer{grant, err}
	}()
	check := <-checks
	if check.CardID != "claude-proxy-test" || check.Level != "view" {
		t.Fatalf("unexpected check target: card=%q level=%q", check.CardID, check.Level)
	}
	if check.Headers["cf-access-jwt-assertion"] != "synthetic-token" || len(check.Headers) != 1 {
		t.Fatal("sent application credentials or missed advertised identity headers")
	}
	check.Answer <- result
	got := <-finished
	return got.grant, got.err
}

func TestIdentityPresenceDoesNotGrantProxyAccess(t *testing.T) {
	a, _, checks := accessDaemon(t)
	for _, result := range []map[string]any{
		refusedIdentity("anonymous"),
		refusedIdentity("no-grant"),
		{"allowed": true, "visitor": nil, "reason": nil},
		{"allowed": true, "visitor": map[string]any{"leafId": "leaf-1", "verifier": "unknown", "externalId": "x", "passkey": false}, "reason": nil},
	} {
		if _, err := authorize(t, a, checks, result); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("identity without a valid grant was accepted: %v", err)
		}
	}
	if _, err := authorize(t, a, checks, allowedIdentity()); err != nil {
		t.Fatal(err)
	}
}

func TestRevocationBeforeWatchCannotBeMissedAndReconnectDoesNotResume(t *testing.T) {
	a, client, checks := accessDaemon(t)
	grant, err := authorize(t, a, checks, allowedIdentity())
	if err != nil {
		t.Fatal(err)
	}
	a.Changed(client) // The grant changes before the response starts watching.
	lost := make(chan struct{})
	go a.Watch(context.Background(), grant, func() { close(lost) })
	check := <-checks
	check.Answer <- refusedIdentity("no-grant")
	<-lost
	grant, err = authorize(t, a, checks, allowedIdentity())
	if err != nil {
		t.Fatal(err)
	}
	a.Disconnect(client)
	if err := a.Connect(client, "claude-proxy-test", []string{"cf-access-jwt-assertion"}); err != nil {
		t.Fatal(err)
	}
	lost = make(chan struct{})
	go a.Watch(context.Background(), grant, func() { close(lost) })
	<-lost // Even a fast reconnect must cancel the old response without a new check.
}

func nextIdentityCheck(t *testing.T, checks <-chan checkedIdentity) checkedIdentity {
	t.Helper()
	select {
	case check := <-checks:
		return check
	case <-time.After(2 * time.Second):
		t.Fatal("authorization did not reach its next identity check")
		return checkedIdentity{}
	}
}

func TestAuthorizationRetriesVersionChangesButKeepsRefusalsAndEpochsClosed(t *testing.T) {
	for _, scenario := range []string{"allowed", "refused", "reconnected"} {
		t.Run(scenario, func(t *testing.T) {
			a, client, checks := accessDaemon(t)
			finished := make(chan error, 1)
			go func() {
				_, err := a.Authorize(context.Background(), http.Header{"Cf-Access-Jwt-Assertion": {"synthetic-token"}})
				finished <- err
			}()
			first := nextIdentityCheck(t, checks)
			a.Changed(client)
			first.Answer <- allowedIdentity()
			fresh := nextIdentityCheck(t, checks)
			result := allowedIdentity()
			if scenario == "refused" {
				result = refusedIdentity("no-grant")
			}
			if scenario == "reconnected" {
				a.Disconnect(client)
				if err := a.Connect(client, "claude-proxy-test", []string{"cf-access-jwt-assertion"}); err != nil {
					t.Fatal(err)
				}
			}
			fresh.Answer <- result
			select {
			case err := <-finished:
				if scenario == "allowed" && err != nil || scenario != "allowed" && !errors.Is(err, ErrAccessDenied) {
					t.Fatalf("authorization result after %s: %v", scenario, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("authorization did not finish")
			}
		})
	}
}

func TestAuthorizationRetriesAreBoundedDuringGrantChurn(t *testing.T) {
	a, client, checks := accessDaemon(t)
	finished := make(chan error, 1)
	go func() {
		_, err := a.Authorize(context.Background(), http.Header{"Cf-Access-Jwt-Assertion": {"synthetic-token"}})
		finished <- err
	}()
	for attempt := 0; attempt < 3; attempt++ {
		check := nextIdentityCheck(t, checks)
		a.Changed(client)
		check.Answer <- allowedIdentity()
	}
	select {
	case err := <-finished:
		if !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("continuous stale checks did not fail closed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("authorization retries were unbounded")
	}
}

func TestWatchRetriesUnrelatedChangesThenCancelsARefusedRefresh(t *testing.T) {
	a, client, checks := accessDaemon(t)
	grant, err := authorize(t, a, checks, allowedIdentity())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.Changed(client)
	lost := make(chan struct{})
	go a.Watch(ctx, grant, func() { close(lost) })
	first := nextIdentityCheck(t, checks)
	a.Changed(client)
	first.Answer <- allowedIdentity()
	fresh := nextIdentityCheck(t, checks)
	fresh.Answer <- allowedIdentity()
	// Another change must still be watched after the successful retry.
	a.Changed(client)
	refused := nextIdentityCheck(t, checks)
	refused.Answer <- refusedIdentity("no-grant")
	select {
	case <-lost:
	case <-time.After(2 * time.Second):
		t.Fatal("the refreshed refusal did not end the stream")
	}
}

func TestWatchCannotExtendAnExpiredGrantWhileARefreshWaits(t *testing.T) {
	a, client, checks := accessDaemon(t)
	grant, err := authorize(t, a, checks, allowedIdentity())
	if err != nil {
		t.Fatal(err)
	}
	grant.Until = time.Now().Add(500 * time.Millisecond)
	a.Changed(client)
	lost := make(chan struct{})
	go a.Watch(context.Background(), grant, func() { close(lost) })
	_ = nextIdentityCheck(t, checks) // The daemon never answers this refresh.
	select {
	case <-lost:
	case <-time.After(2 * time.Second):
		t.Fatal("an unanswered refresh kept an expired grant alive")
	}
}
