package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/core"
	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/testsocket"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

type fakeCore struct {
	mu        sync.Mutex
	accounts  []core.Account
	err       error
	login     core.Login
	target    string
	done      bool
	loginErr  error
	callback  []string
	cancelled int
}

func (f *fakeCore) Accounts(context.Context) ([]core.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.accounts), f.err
}

func (f *fakeCore) Remove(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts = slices.DeleteFunc(f.accounts, func(a core.Account) bool { return a.ID == id })
	return f.err
}

func (f *fakeCore) StartLogin(_ context.Context, provider, accountID string) (core.Login, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.target = provider + "/" + accountID
	return f.login, nil
}

func (f *fakeCore) LoginDone(context.Context, string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.done, f.loginErr
}

func (f *fakeCore) Callback(_ context.Context, state, code, failure string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.callback, f.done = []string{state, code, failure}, true
	return nil
}

func (f *fakeCore) CancelLogin(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelled++
	return nil
}

func account(id, provider string, change func(*core.Account)) core.Account {
	a := core.Account{ID: id + ".json", Provider: provider, Email: id + "@example.com"}
	if change != nil {
		change(&a)
	}
	return a
}

func signals(at time.Time, pairs ...string) func(*core.Account) {
	return func(a *core.Account) {
		a.Quota.ObservedAt, a.Quota.Signals = at, map[string]string{}
		for i := 0; i < len(pairs); i += 2 {
			a.Quota.Signals[pairs[i]] = pairs[i+1]
		}
	}
}

func TestListShowsWhoIsSignedInAndHowMuchIsLeft(t *testing.T) {
	limited := account("full", "claude", func(a *core.Account) { a.Unavailable, a.QuotaBlocked, a.RetryAfter = true, true, now.Add(time.Hour) })
	fake := &fakeCore{accounts: []core.Account{
		account("a", "claude", signals(now.Add(-time.Minute),
			"Anthropic-Ratelimit-Unified-5h-Utilization", "0.42", "Anthropic-Ratelimit-Unified-5h-Reset", "1798117200",
			"Anthropic-Ratelimit-Unified-7d-Utilization", "0.9", "Anthropic-Ratelimit-Unified-7d-Reset", "1700000000")),
		limited,
		account("c", "codex", signals(now, "X-Codex-Primary-Used-Percent", "7")),
		account("off", "codex", func(a *core.Account) { a.Disabled = true }),
		account("x", "unknown", nil),
		{ID: "nameless.json", Provider: "xai", SignInNeeded: true},
	}}
	list, err := List(context.Background(), fake, now)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string][]Account{}
	for _, provider := range list {
		if provider.Accounts == nil {
			t.Errorf("%s has null accounts", provider.ID)
		}
		byID[provider.ID] = provider.Accounts
	}
	claude := byID["claude"]
	if len(claude) != 2 || claude[0].Name != "a@example.com" || claude[0].State != Ready || claude[0].SeenAt != now.Add(-time.Minute).UnixMilli() {
		t.Fatalf("claude: %+v", claude)
	}
	if want := []Usage{{"5 hours", 42, 1798117200000}, {"7 days", 0, 0}}; !slices.Equal(claude[0].Limits, want) {
		t.Errorf("limits %+v, want %+v (the second window is over)", claude[0].Limits, want)
	}
	if claude[1].State != Limited || claude[1].Until != now.Add(time.Hour).UnixMilli() {
		t.Errorf("limited: %+v", claude[1])
	}
	if codex := byID["codex"]; len(codex) != 2 || codex[0].Limits[0].Percent != 7 || codex[1].State != Off {
		t.Errorf("codex: %+v", codex)
	}
	if xai := byID["xai"]; len(xai) != 1 || xai[0].Name != "nameless.json" || xai[0].State != SignIn {
		t.Errorf("xai: %+v", xai)
	}
	if _, offered := byID["meta"]; !offered {
		t.Error("a provider without accounts is not offered")
	}
}

func TestAModelAtItsLimitDoesNotStopTheAccount(t *testing.T) {
	var stored core.Account
	raw := `{"name":"a.json","provider":"claude","email":"a@example.com","quota_blocked":true,"unavailable":false,"cooldowns":[
		{"scope":"model","model_key":"claude-opus-5-6","retry_at":"2026-12-24T13:00:00Z","reason":"quota"},
		{"scope":"model","model_key":"claude-old","retry_at":"2026-12-24T11:00:00Z","reason":"quota"},
		{"scope":"model","model_key":"claude-broken","retry_at":"2026-12-24T13:00:00Z","reason":"server_error"}]}`
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	list, _ := List(context.Background(), &fakeCore{accounts: []core.Account{stored}}, now)
	got := list[0].Accounts[0]
	if got.State != Ready || !slices.Equal(got.Models, []Model{{"claude-opus-5-6", now.Add(time.Hour).UnixMilli()}}) || len(Issues(list, nil, now)) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestIssues(t *testing.T) {
	limited := func(until time.Duration) func(*core.Account) {
		return func(a *core.Account) { a.Unavailable, a.QuotaBlocked, a.RetryAfter = true, true, now.Add(until) }
	}
	signIn := func(a *core.Account) { a.SignInNeeded = true }
	off := func(a *core.Account) { a.Disabled = true }
	failing := func(a *core.Account) { a.Unavailable = true }
	for name, test := range map[string]struct {
		accounts []core.Account
		want     string
	}{
		"ready":              {[]core.Account{account("a", "claude", nil)}, ""},
		"one of two limited": {[]core.Account{account("a", "claude", nil), account("b", "claude", limited(time.Hour))}, ""},
		"all limited": {[]core.Account{account("a", "claude", limited(3*time.Hour)), account("b", "claude", limited(time.Hour))},
			"claude-proxy.limit_reached/claude: Claude: every working account is at its limit until Thu 24 Dec 13:00 UTC"},
		"one needs sign-in":   {[]core.Account{account("a", "claude", nil), account("b", "claude", signIn)}, "accounts.error/claude: Claude: 1 of 2 accounts need a new sign-in"},
		"all need sign-in":    {[]core.Account{account("a", "codex", signIn), account("b", "claude", nil)}, "accounts.logged_out/codex: ChatGPT: every account needs a new sign-in"},
		"one fails":           {[]core.Account{account("a", "claude", nil), account("b", "claude", failing)}, "accounts.error/claude: Claude: 1 of 2 accounts do not work now"},
		"nobody":              {nil, "accounts.logged_out/: Nobody is signed in on this machine"},
		"only switched off":   {[]core.Account{account("a", "claude", off)}, "accounts.logged_out/: Nobody is signed in on this machine"},
		"limited and expired": {[]core.Account{account("a", "claude", limited(-time.Hour))}, "claude-proxy.limit_reached/claude: Claude: every working account is at its limit"},
	} {
		list, _ := List(context.Background(), &fakeCore{accounts: test.accounts}, now)
		var got []string
		for _, issue := range Issues(list, nil, now) {
			got = append(got, issue.Kind+"/"+issue.SlotID+": "+issue.Detail)
			if strings.Contains(issue.Detail, "@") {
				t.Errorf("%s: an issue names an account", name)
			}
		}
		if strings.Join(got, "\n") != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	if issues := Issues(nil, core.ErrUnreachable, now); len(issues) != 1 || issues[0].Kind != IssueCore {
		t.Errorf("a stopped core: %+v", issues)
	}
	declared := map[string]bool{}
	for _, kind := range IssueKinds {
		declared[kind.Kind] = true
	}
	if !declared[IssueCore] || !declared[IssueLimited] || !declared[IssueNoAccounts] {
		t.Error("an issue kind is not declared")
	}
}

func TestIssuesKeepTheirStartAndFitACardWithoutAccounts(t *testing.T) {
	first := Stamp([]kitshn.CardIssue{{Kind: "accounts.logged_out"}, {Kind: IssueLimited, SlotID: "codex"}}, nil, now)
	later := Stamp([]kitshn.CardIssue{{Kind: IssueLimited, SlotID: "codex"}, {Kind: IssueLimited, SlotID: "claude"}}, first, now.Add(time.Hour))
	if later[0].Since != now.UnixMilli() || later[1].Since != now.Add(time.Hour).UnixMilli() {
		t.Fatalf("%+v", later)
	}
	plain := WithoutSlots(append(first, later...))
	if len(plain) != 2 || plain[0].Kind != IssueNoAccounts || plain[1].Kind != IssueLimited || plain[1].SlotID != "" {
		t.Fatalf("%+v", plain)
	}
}

func input(slot, accountID string) json.RawMessage {
	raw, _ := json.Marshal(map[string]string{"cardId": "card", "slotId": slot, "accountId": accountID})
	return raw
}

func TestLogoutRemovesExactlyWhatWasNamed(t *testing.T) {
	card, other := "card", "other"
	fresh := func() *fakeCore {
		return &fakeCore{accounts: []core.Account{account("a", "claude", nil), account("b", "claude", nil), account("c", "codex", nil)}}
	}
	for _, test := range []struct {
		slot, id string
		card     *string
		left     int
		fails    bool
	}{
		{"claude", "a.json", &card, 2, false},
		{"claude", "", &card, 3, true}, // Two accounts match.
		{"codex", "", &card, 2, false},
		{"claude", "c.json", &card, 3, true}, // An account of another provider.
		{"claude", "../a.json", &card, 3, true},
		{"nope", "", &card, 3, true},
		{"claude", "a.json", &other, 3, true},
		{"claude", "a.json", nil, 3, true},
	} {
		fake := fresh()
		_, err := Logout(context.Background(), fake, input(test.slot, test.id), test.card, card)
		if (err != nil) != test.fails || len(fake.accounts) != test.left {
			t.Errorf("%+v: err %v, %d left", test, err, len(fake.accounts))
		}
	}
}

func TestSignInLinkOpensOnlyItsOrigin(t *testing.T) {
	for link, want := range map[string]bool{
		"https://claude.ai/oauth?x=1": true, "https://claude.ai": true, "https://claude.ai?x": true,
		"https://claude.ai.evil.example/": false, "https://claude.ai@evil.example/": false,
		"https://claude.ai:444/": false, "http://claude.ai/": false, "https://claude.ai\\@evil.example": false, "": false,
	} {
		if signInLink(link, "https://claude.ai") != want {
			t.Errorf("signInLink(%q) != %v", link, want)
		}
	}
}

func TestPastedAnswer(t *testing.T) {
	for text, want := range map[string]string{
		"http://localhost:54545/callback?code=c&state=s":       "c|",
		" http://127.0.0.1:1/cb?error=access_denied&state=s\n": "|access_denied",
		"c#s": "c|",
		"http://localhost/callback?code=c&state=other": "",
		"http://localhost/callback?code=c":             "",
		"c#other":                                      "", "#s": "", "hello": "", "": "",
	} {
		code, failure, ok := pastedAnswer(text, "s")
		got := ""
		if ok {
			got = code + "|" + failure
		}
		if got != want {
			t.Errorf("pastedAnswer(%q) = %q, want %q", text, got, want)
		}
	}
}

// signIn runs Login over a real plugin socket. write sends one line of the browser when the first step arrives.
func signIn(t *testing.T, fake *fakeCore, raw json.RawMessage, write string) (messages []map[string]any, exit int, changed bool) {
	t.Helper()
	saved := pollInterval
	pollInterval = 10 * time.Millisecond
	defer func() { pollInterval = saved }()
	listener, path := testsocket.Listen(t)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := kitshn.StartAt(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn := <-accepted
	defer conn.Close()
	encoder, decoder := json.NewEncoder(conn), json.NewDecoder(conn)
	_ = encoder.Encode(map[string]any{"type": "session-open", "session": 1, "op": LoginOp, "cardId": "card", "input": raw})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		Login(ctx, fake, <-client.Sessions(), "card", func() { changed = true })
	}()
	exit = -1
	for {
		var frame struct {
			Type  string
			Frame []byte
		}
		if err := decoder.Decode(&frame); err != nil {
			t.Fatal(err)
		}
		if frame.Type == "session-close" {
			break
		}
		decoded, err := kitshn.DecodeFrame(frame.Frame)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.Unmarshal(decoded.Payload, &body)
		if decoded.Channel == kitshn.ChannelExit {
			exit = int(body["code"].(float64))
			continue
		}
		messages = append(messages, body)
		if len(messages) == 1 && write != "" {
			_ = encoder.Encode(map[string]any{"type": "session-frame", "session": 1, "frame": kitshn.EncodeFrame(kitshn.ChannelStdin, 0, []byte(write+"\n"))})
		}
	}
	<-finished
	return messages, exit, changed
}

func TestSignInWithAPastedAddress(t *testing.T) {
	fake := &fakeCore{accounts: []core.Account{account("a", "claude", nil)}, login: core.Login{State: "s", URL: "https://claude.ai/oauth"}}
	messages, exit, changed := signIn(t, fake, input("claude", "a.json"), `{"kind":"callback","value":"http://localhost:1/callback?code=c&state=s"}`)
	if exit != 0 || !changed || len(messages) != 2 || messages[0]["kind"] != "pkce_redirect" || messages[0]["authUrl"] != "https://claude.ai/oauth" || messages[1]["kind"] != "done" {
		t.Fatalf("exit %d, changed %v, %v", exit, changed, messages)
	}
	if fake.target != "claude/a.json" || !slices.Equal(fake.callback, []string{"s", "c", ""}) || fake.cancelled != 0 {
		t.Fatalf("%+v", fake)
	}
}

func TestSignInWithACode(t *testing.T) {
	fake := &fakeCore{done: true, login: core.Login{State: "s", URL: "https://accounts.x.ai/device", UserCode: "AB-CD", ExpiresIn: 60}}
	messages, exit, _ := signIn(t, fake, input("xai", ""), "")
	if exit != 0 || messages[0]["kind"] != "device_code" || messages[0]["userCode"] != "AB-CD" || messages[0]["verificationUrl"] != "https://accounts.x.ai/device" {
		t.Fatalf("exit %d, %v", exit, messages)
	}
}

func TestSignInThatFailsIsCancelledAndSaysWhy(t *testing.T) {
	link := core.Login{State: "s", URL: "https://claude.ai/oauth"}
	for name, test := range map[string]struct {
		fake  *fakeCore
		slot  string
		write string
		want  string
		stops int
	}{
		"cancel":        {&fakeCore{login: link}, "claude", `{"kind":"cancel"}`, "cancelled", 1},
		"other sign-in": {&fakeCore{login: link}, "claude", `{"kind":"callback","value":"c#other"}`, "does not belong", 1},
		"refused":       {&fakeCore{login: link, loginErr: errors.New("wrong account")}, "claude", "", "wrong account", 1},
		"expired":       {&fakeCore{login: core.Login{State: "s", URL: link.URL, ExpiresIn: 1}}, "claude", "", "too long", 1},
		"wrong origin":  {&fakeCore{login: core.Login{State: "s", URL: "https://evil.example/"}}, "claude", "", "does not open https://claude.ai", 1},
		"no provider":   {&fakeCore{}, "nope", "", "no provider", 0},
	} {
		messages, exit, changed := signIn(t, test.fake, input(test.slot, ""), test.write)
		last := messages[len(messages)-1]
		text, _ := last["message"].(string)
		if exit != 1 || changed || last["kind"] != "error" || !strings.Contains(text, test.want) || test.fake.cancelled != test.stops {
			t.Errorf("%s: exit %d, changed %v, cancelled %d, %v", name, exit, changed, test.fake.cancelled, messages)
		}
	}
}
