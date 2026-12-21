package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/accounts"
	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/testsocket"
)

type accountRequest struct {
	Type, ID, Op, CardID, Version, Plugin string
	Ops                                   []kitshn.OpSpec
	AuthOrigins                           []string
	Issues                                json.RawMessage
	Session                               int
	Frame                                 []byte
	Error                                 json.RawMessage
	OK                                    bool
	Data                                  struct{ Removed int }
}

func TestManagedAccountsConnection(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir, filepath.Join(dir, "kitshn"))
	if err != nil {
		t.Fatal(err)
	}
	s.clientPath = filepath.Join(dir, "settings.json")
	ln, path := testsocket.Listen(t)
	t.Setenv("KITSHN_PLUGINS_SOCKET", path)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	for connection := 0; connection < 2; connection++ {
		func() {
			runCtx, stopRun := context.WithCancel(ctx)
			finished := make(chan error, 1)
			go func() { finished <- s.connected(runCtx) }()
			defer func() { stopRun(); <-finished }()
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			dec, enc := json.NewDecoder(conn), json.NewEncoder(conn)
			send := func(v any) {
				t.Helper()
				if err := enc.Encode(v); err != nil {
					t.Fatal(err)
				}
			}
			read := func(kind string) accountRequest {
				t.Helper()
				var req accountRequest
				if err := dec.Decode(&req); err != nil {
					t.Fatalf("reading %s: %v", kind, err)
				}
				if kind != "" && req.Type != kind {
					t.Fatalf("got %s want %s", req.Type, kind)
				}
				return req
			}
			reply := func(req accountRequest, data any) {
				send(map[string]any{"type": "reply", "id": req.ID, "ok": true, "data": data})
			}
			checkIssue := func(req accountRequest, card, kind string) {
				t.Helper()
				var issues []kitshn.CardIssue
				if req.Type != "card-issue" || req.CardID != card || json.Unmarshal(req.Issues, &issues) != nil || issues == nil {
					t.Fatal("invalid issue replacement")
				}
				if kind == "" && len(issues) == 0 {
					return
				}
				if len(issues) != 1 || issues[0].Kind != kind || issues[0].Since <= 0 || (kind == "accounts.logged_out" && issues[0].SlotID != "claude") {
					t.Fatalf("got %+v want %s", issues, kind)
				}
			}
			reply(read("status"), map[string]any{"machineId": "fixture", "protocol": "4.8.0"})
			reg := read("register")
			modes := map[string]string{}
			for _, op := range reg.Ops {
				modes[op.Name] = op.Mode
				if op.Level != "control" {
					t.Fatal("wrong level")
				}
			}
			var declarations []kitshn.IssueDecl
			if reg.Version != "4.8.0" || reg.Plugin != "claude-proxy" || !reflect.DeepEqual(modes, map[string]string{"claude-proxy.deploy": "call", "claude-proxy.login": "session", "claude-proxy.logout": "call"}) ||
				!reflect.DeepEqual(reg.AuthOrigins, []string{"https://claude.ai", "https://auth.openai.com"}) || json.Unmarshal(reg.Issues, &declarations) != nil || len(declarations) != 2 || declarations[0].Kind != accounts.IssuePoolEmpty || declarations[1].Kind != accounts.IssueCoreUnreachable {
				t.Fatal("unexpected manifest")
			}
			reply(reg, map[string]any{"protocol": "4.8.0"})
			send(map[string]any{"type": "state", "blob": map[string]any{"machine": map[string]any{}}})
			reply(read("expose"), nil)
			card := read("call-op")
			if connection == 1 {
				if card.Op != "card.set_capability" {
					t.Fatalf("reconnect op %s", card.Op)
				}
				reply(card, nil)
				req := read("card-issue")
				checkIssue(req, "replacement", "accounts.logged_out")
				reply(req, nil)
				return
			}
			if card.Op != "card.create" {
				t.Fatal("missing card.create")
			}
			reply(card, map[string]any{"cardId": fakeCardID})
			req := read("card-issue")
			checkIssue(req, fakeCardID, "accounts.logged_out")
			send(map[string]any{"type": "reply", "id": req.ID, "ok": false, "error": "the card keeps no accounts"})
			req = read("card-issue")
			checkIssue(req, fakeCardID, accounts.IssuePoolEmpty)
			reply(req, nil)
			send(map[string]any{"type": "grants-changed", "cardIds": []string{fakeCardID}})
			req = read("card-issue")
			checkIssue(req, fakeCardID, "accounts.logged_out")
			// While the issue acknowledgement is pending, dispatch a login.
			input := map[string]string{"cardId": fakeCardID, "slotId": "claude"}
			send(map[string]any{"type": "session-open", "session": 7, "op": accounts.LoginOp, "cardId": fakeCardID, "input": input})
			for _, channel := range []uint8{kitshn.ChannelStdout, kitshn.ChannelExit} {
				msg := read("session-frame")
				frame, err := kitshn.DecodeFrame(msg.Frame)
				if err != nil || msg.Session != 7 || frame.Stream != 0 || frame.Channel != channel {
					t.Fatal("wrong login frame")
				}
				var body struct {
					Kind, Message string
					Code          int
				}
				if json.Unmarshal(frame.Payload, &body) != nil || (channel == kitshn.ChannelStdout && (body.Kind != "error" || body.Message != "local CLIProxyAPI binary is missing on this machine")) || (channel == kitshn.ChannelExit && body.Code != 1) {
					t.Fatal("login was not dispatched to the account manager")
				}
			}
			if msg := read("session-close"); msg.Session != 7 || string(msg.Error) != "null" {
				t.Fatal("bad login close")
			}
			reply(req, nil)
			if err := os.MkdirAll(s.authDir, 0700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(s.authDir, "pool.json")
			if err := os.WriteFile(file, []byte(`{"type":"claude"}`), 0600); err != nil {
				t.Fatal(err)
			}
			s.issueTrigger <- struct{}{}
			req = read("card-issue")
			checkIssue(req, fakeCardID, "")
			reply(req, nil)
			send(map[string]any{"type": "op", "id": "logout", "op": accounts.LogoutOp, "cardId": fakeCardID, "input": input})
			var result, reported bool
			for i := 0; i < 2; i++ {
				msg := read("")
				if msg.Type == "result" {
					result = msg.ID == "logout" && msg.OK && msg.Data.Removed == 1
				} else {
					checkIssue(msg, fakeCardID, "accounts.logged_out")
					reported = true
					reply(msg, nil)
				}
			}
			if _, err := os.Stat(file); !os.IsNotExist(err) || !result || !reported {
				t.Fatal("logout did not remove and report")
			}
			// A replacement card needs its own report, even when health is unchanged.
			send(map[string]any{"type": "reach-changed", "peers": []any{}})
			reply(read("expose"), nil)
			req = read("call-op")
			send(map[string]any{"type": "reply", "id": req.ID, "ok": false, "code": "not-found", "error": "gone"})
			req = read("call-op")
			if req.Op != "card.create" {
				t.Fatal("no replacement card")
			}
			reply(req, map[string]any{"cardId": "replacement"})
			req = read("card-issue")
			checkIssue(req, "replacement", "accounts.logged_out")
			reply(req, nil)
		}()
	}
}
