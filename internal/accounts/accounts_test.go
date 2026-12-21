package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/testsocket"
)

func writeFixture(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

const healthy = `{"type":"claude","email":"example@example.invalid","access_token":"synthetic-private-value"}`

func TestScanAndEvaluate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expiring := now.Add(time.Hour).UnixMilli()
	recentlyExpired := now.Add(-30 * time.Second).UnixMilli()
	hardExpired := fmt.Sprintf(`{"type":"claude","expired":%d}`, now.Add(-15*time.Minute).Unix())
	for _, tc := range []struct {
		name             string
		files            []string
		corrupt          int
		advanceAfter     time.Duration
		issues, fallback []string
		wantExpiry       int64
	}{
		{"healthy", []string{healthy}, 0, 0, nil, nil, 0},
		{"empty", nil, 0, 0, []string{"accounts.logged_out"}, []string{IssuePoolEmpty}, 0},
		{"recently expired grace", []string{fmt.Sprintf(`{"type":"claude","expired":%d}`, recentlyExpired)}, 0, 0, []string{"accounts.expiring"}, nil, recentlyExpired},
		{"all expired", []string{hardExpired, hardExpired}, 0, DefaultExpiredGrace + time.Minute, []string{"accounts.logged_out"}, []string{IssuePoolEmpty}, 0},
		{"partial", []string{healthy, hardExpired, `{"type":"claude","disabled":true}`}, 0, DefaultExpiredGrace + time.Minute, []string{"accounts.error"}, nil, 0},
		{"expiring", []string{fmt.Sprintf(`{"provider":"anthropic","expired":%d}`, expiring)}, 0, 0, []string{"accounts.expiring"}, nil, expiring},
		{"stale", []string{`{"type":"claude","last_refresh":"2025-11-30T00:00:00Z"}`}, 0, 0, []string{"accounts.stale"}, nil, 0},
		{"corrupt", []string{healthy, "{synthetic-private-value"}, 1, 0, []string{"accounts.error"}, nil, 0},
		{"unrelated", []string{healthy, `{"type":"antigravity"}`}, 0, 0, nil, nil, 0},
		{"offline", []string{healthy}, 0, 0, []string{IssueCoreUnreachable}, []string{IssueCoreUnreachable}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, data := range tc.files {
				writeFixture(t, dir, fmt.Sprintf("claude-example@example.invalid-%d.json", i), data)
			}
			statuses, corrupt, err := ScanAuthDir(dir)
			want := len(tc.files) - tc.corrupt
			if tc.name == "unrelated" {
				want--
			}
			if err != nil || corrupt != tc.corrupt || len(statuses) != want {
				t.Fatalf("statuses=%d corrupt=%d err=%v", len(statuses), corrupt, err)
			}
			m := NewMonitor()
			cur := now
			m.Now = func() time.Time { return cur }
			result := m.Evaluate(dir, nil, tc.name != "offline")
			if tc.advanceAfter > 0 {
				cur = now.Add(tc.advanceAfter)
				result = m.Evaluate(dir, nil, tc.name != "offline")
			}
			wantSince := cur.UnixMilli()
			if tc.name == "partial" {
				// disabled account was already broken on the initial observation at `now`.
				wantSince = now.UnixMilli()
			}
			check := func(issues []kitshn.CardIssue, want []string) {
				t.Helper()
				var kinds []string
				for _, issue := range issues {
					kinds = append(kinds, issue.Kind)
					if strings.ContainsAny(issue.Detail, "@") || strings.Contains(issue.Detail, "synthetic-private-value") || strings.Contains(issue.Detail, ".json") {
						t.Fatal("issue revealed local metadata")
					}
					if issue.Since != wantSince {
						t.Errorf("wrong first observation: got %d want %d", issue.Since, wantSince)
					}
					if issue.Kind == "accounts.expiring" && (issue.ExpiresAt == nil || *issue.ExpiresAt != tc.wantExpiry) {
						t.Errorf("wrong expiry: got %v want %d", issue.ExpiresAt, tc.wantExpiry)
					}
				}
				if !slices.Equal(kinds, want) {
					t.Fatalf("issues %v, want %v", kinds, want)
				}
			}
			check(result.WithAccounts, tc.issues)
			check(result.PluginOnly, tc.fallback)
		})
	}
}

func TestWakeFromSleepGraceAnchoredToFirstObservation(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	// Token expired 3 hours ago while the machine was asleep.
	expired3h := now.Add(-3 * time.Hour).UnixMilli()
	writeFixture(t, dir, "claude.json", fmt.Sprintf(`{"type":"claude","expired":%d}`, expired3h))

	m := NewMonitor()
	cur := now
	m.Now = func() time.Time { return cur }

	// First poll after wake must report a warning, not an un-debounced critical page.
	first := m.Evaluate(dir, nil, true)
	if len(first.WithAccounts) != 1 || first.WithAccounts[0].Kind != "accounts.expiring" || first.WithAccounts[0].Severity != "warning" {
		t.Fatalf("expected warning on first post-sleep observation, got %+v", first.WithAccounts)
	}
	if len(first.PluginOnly) != 0 {
		t.Fatalf("expected no critical pool_empty during post-sleep grace, got %+v", first.PluginOnly)
	}

	// Still inside the 10-minute grace window after 9 minutes.
	cur = now.Add(9 * time.Minute)
	mid := m.Evaluate(dir, nil, true)
	if len(mid.WithAccounts) != 1 || mid.WithAccounts[0].Kind != "accounts.expiring" {
		t.Fatalf("expected warning while inside grace window, got %+v", mid.WithAccounts)
	}

	// Escalate to critical after grace elapses without CLIProxyAPI refreshing the token.
	cur = now.Add(11 * time.Minute)
	after := m.Evaluate(dir, nil, true)
	if len(after.WithAccounts) != 1 || after.WithAccounts[0].Kind != "accounts.logged_out" || after.WithAccounts[0].Severity != "critical" {
		t.Fatalf("expected critical logged_out after grace, got %+v", after.WithAccounts)
	}
	if len(after.PluginOnly) != 1 || after.PluginOnly[0].Kind != IssuePoolEmpty {
		t.Fatalf("expected pool_empty after grace, got %+v", after.PluginOnly)
	}
}

func TestIssueLifetimeAndNamedSlot(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "pool.json", healthy)
	bindings := map[string]SlotBinding{"claude_work": {Provider: ProviderClaude, Files: []string{"work.json"}}}
	m := NewMonitor()
	now := time.Now()
	m.Now = func() time.Time { return now }
	evaluate := func() []kitshn.CardIssue { return m.Evaluate(dir, bindings, true).WithAccounts }
	first := evaluate()
	if len(first) != 1 || first[0].SlotID != "claude_work" || first[0].Kind != "accounts.logged_out" {
		t.Fatalf("named slot used pool: %+v", first)
	}
	now = now.Add(time.Hour)
	if !EqualIssues(first, evaluate()) {
		t.Fatal("poll changed since")
	}
	path := writeFixture(t, dir, "work.json", healthy)
	if len(evaluate()) != 0 {
		t.Fatal("healthy slot still has issues")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := evaluate(); len(got) != 1 || got[0].Since != now.UnixMilli() {
		t.Fatal("since did not reset after recovery")
	}
}

func newManager(t *testing.T) (*Manager, chan struct{}) {
	t.Helper()
	data := t.TempDir()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	config := writeFixture(t, data, "config.yaml", "auth-dir: auth\n")
	changes := make(chan struct{}, 8)
	m := NewManager(data, filepath.Join(data, "auth"), bin, config, NewSlotStore(data), func() { changes <- struct{}{} })
	return m, changes
}

func logout(t *testing.T, m *Manager, slot string, want int) {
	t.Helper()
	card := "test-card"
	input, _ := json.Marshal(slotInput{card, slot})
	got, err := m.HandleLogout(input, &card, card)
	if err != nil || got["removed"] != want {
		t.Fatalf("logout %s = %v, %v", slot, got, err)
	}
}

func TestLogoutIsolatedAndRepeatable(t *testing.T) {
	m, changes := newManager(t)
	if err := os.Mkdir(m.AuthDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"work.json", "pool.json", "pool2.json"} {
		writeFixture(t, m.AuthDir, name, healthy)
	}
	writeFixture(t, m.AuthDir, "codex.json", `{"type":"codex"}`)
	if err := m.Store.Bind("claude_work", "claude", "work.json"); err != nil {
		t.Fatal(err)
	}
	logout(t, m, "claude_unknown", 0)
	logout(t, m, "claude_work", 1)
	logout(t, m, "claude_work", 0)
	if _, err := os.Stat(filepath.Join(m.AuthDir, "work.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("named file remains")
	}
	bindings, err := m.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := bindings["claude_work"]; !ok || len(got.Files) != 0 {
		t.Fatalf("logged-out named slot must stay tracked with empty files, got %+v", bindings)
	}
	// Logged-out named slot and logged-out codex pool must report accounts.logged_out, never Ready.
	logout(t, m, "codex", 1)
	bindings, err = m.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	eval := NewMonitor().Evaluate(m.AuthDir, bindings, true)
	loggedOutSlots := map[string]bool{}
	for _, issue := range eval.WithAccounts {
		if issue.Kind == "accounts.logged_out" && issue.Severity == "critical" {
			loggedOutSlots[issue.SlotID] = true
		}
	}
	for _, slot := range []string{"claude_work", "claude_unknown", "codex"} {
		if !loggedOutSlots[slot] {
			t.Fatalf("signed-out slot %q did not report accounts.logged_out: %+v", slot, eval.WithAccounts)
		}
	}
	writeFixture(t, m.AuthDir, "other.json", healthy)
	if err := m.Store.Bind("claude_other", "claude", "other.json"); err != nil {
		t.Fatal(err)
	}
	logout(t, m, "claude", 2)
	if len(changes) != 5 {
		t.Fatal("missing change notification")
	}
	if got, _, err := ScanAuthDir(m.AuthDir); err != nil || len(got) != 1 || got[0].FileName != "other.json" {
		t.Fatal("pool logout affected independent slots")
	}
}

func TestSymlinksAreNotAccounts(t *testing.T) {
	m, _ := newManager(t)
	if err := os.Mkdir(m.AuthDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	target := writeFixture(t, outside, "account.json", healthy)
	link := filepath.Join(m.AuthDir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlink creation unavailable")
	}
	if statuses, corrupt, err := ScanAuthDir(m.AuthDir); err != nil || len(statuses) != 0 || corrupt != 0 {
		t.Fatal("symlink counted")
	}
	logout(t, m, "claude", 0)
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("link removed")
	}
	m.AuthDir = filepath.Join(m.DataDir, "linked-dir")
	if err := os.Symlink(outside, m.AuthDir); err != nil {
		t.Fatal(err)
	}
	card := "test-card"
	if _, err := m.HandleLogout(json.RawMessage(`{"cardId":"test-card","slotId":"claude"}`), &card, card); err == nil {
		t.Fatal("followed symlink directory")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("target removed")
	}
}

func TestCorruptBindingsPreventDestructiveChanges(t *testing.T) {
	m, _ := newManager(t)
	path := writeFixture(t, m.DataDir, slotStoreFile, "{")
	if err := m.Store.Bind("claude_work", "claude", "work.json"); err == nil {
		t.Fatal("replaced unreadable state")
	}
	card := "test-card"
	if _, err := m.HandleLogout(json.RawMessage(`{"cardId":"test-card","slotId":"claude"}`), &card, card); err == nil {
		t.Fatal("accepted corrupt bindings")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
		t.Fatal("corrupt state changed")
	}
}

// TestHelperProcess runs the login modes in a child copy of this test binary.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("TEST_PROXY_LOGIN_MODE")
	if mode == "" {
		return
	}
	if mode == "failure" {
		fmt.Fprintln(os.Stderr, "authentication failed: example@example.invalid synthetic-private-value callback-code")
		return
	}
	if mode == "codex" {
		fmt.Println("Sign in at https://auth.openai.com/codex/device")
		fmt.Println("Device code: TEST-1234")
	} else {
		ln, err := net.Listen("tcp", "127.0.0.1:"+os.Getenv("TEST_PROXY_CALLBACK_PORT"))
		if err != nil {
			t.Fatal(err)
		}
		callback := make(chan bool, 1)
		srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			callback <- r.Host == ln.Addr().String() && r.URL.Path == "/callback" && q.Get("code") == "callback-code" && q.Get("state") == "fixture" && len(q) == 2
		})}
		go srv.Serve(ln)
		defer srv.Close()
		fmt.Println("https://claude.ai/oauth/authorize?state=fixture")
		select {
		case valid := <-callback:
			if !valid {
				t.Fatal("unexpected callback")
			}
		case <-time.After(12 * time.Second):
			t.Fatal("missing callback")
		}
	}
	if mode != "missing" {
		writeFixture(t, "auth", "account.json", fmt.Sprintf(`{"type":%q}`, mode))
	}
	fmt.Println(mode + " authentication successful")
}

type loginPeer struct {
	t      *testing.T
	enc    *json.Encoder
	dec    *json.Decoder
	client *kitshn.Client
	ctx    context.Context
	m      *Manager
}

func startLoginPeer(t *testing.T, m *Manager, mode string) *loginPeer {
	t.Helper()
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.ClaudeCallbackPort = port.Addr().(*net.TCPAddr).Port
	port.Close()
	m.CmdFactory = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		flag := "-claude-login"
		if mode == "codex" {
			flag = "-codex-device-login"
		}
		if name != m.CoreBin || !slices.Equal(args, []string{"-config", m.ConfigPath, flag, "-no-browser"}) {
			t.Error("wrong login command")
		}
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "TEST_PROXY_LOGIN_MODE="+mode, "TEST_PROXY_CALLBACK_PORT="+strconv.Itoa(m.ClaudeCallbackPort))
		return cmd
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	client, conn := testsocket.Pair(t, ctx)
	return &loginPeer{t, json.NewEncoder(conn), json.NewDecoder(conn), client, ctx, m}
}

func (p *loginPeer) send(data any) {
	p.t.Helper()
	if err := p.enc.Encode(data); err != nil {
		p.t.Fatal(err)
	}
}

func (p *loginPeer) open(id int, card, slot string) {
	p.t.Helper()
	p.send(map[string]any{"type": "session-open", "session": id, "op": LoginOp, "cardId": card, "input": slotInput{card, slot}})
	select {
	case session := <-p.client.Sessions():
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.m.HandleLoginSession(p.ctx, session, "test-card")
		}()
		p.t.Cleanup(func() {
			p.client.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				p.t.Error("login process did not stop")
			}
		})
	case <-p.ctx.Done():
		p.t.Fatal("no session")
	}
}

func (p *loginPeer) stdin(data string) {
	p.send(map[string]any{"type": "session-frame", "session": 1, "frame": kitshn.EncodeFrame(kitshn.ChannelStdin, 0, []byte(data))})
}

func (p *loginPeer) read(id int, channel uint8) map[string]any {
	p.t.Helper()
	var msg struct {
		Type    string
		Session int
		Frame   []byte
	}
	if err := p.dec.Decode(&msg); err != nil {
		p.t.Fatal(err)
	}
	frame, err := kitshn.DecodeFrame(msg.Frame)
	if err != nil || msg.Type != "session-frame" || msg.Session != id || frame.Channel != channel || frame.Stream != 0 {
		p.t.Fatalf("wrong frame id=%d channel=%d", msg.Session, frame.Channel)
	}
	if channel == kitshn.ChannelStdout && !strings.HasSuffix(string(frame.Payload), "\n") {
		p.t.Fatal("not NDJSON")
	}
	var body map[string]any
	if err := json.Unmarshal(frame.Payload, &body); err != nil {
		p.t.Fatal(err)
	}
	return body
}

func (p *loginPeer) finish(id int, reason string) {
	p.t.Helper()
	body := p.read(id, kitshn.ChannelStdout)
	code := 0
	if reason != "" {
		code = 1
		message, _ := body["message"].(string)
		if body["kind"] != "error" || !strings.Contains(message, reason) {
			p.t.Fatalf("expected %q refusal, got %v", reason, body["kind"])
		}
		for _, private := range []string{"@", "synthetic-private-value", "callback-code"} {
			if strings.Contains(message, private) {
				p.t.Fatal("helper output leaked")
			}
		}
	} else if body["kind"] != "done" {
		p.t.Fatalf("expected done, got %v", body)
	}
	if got := p.read(id, kitshn.ChannelExit); got["code"] != float64(code) {
		p.t.Fatalf("exit %v", got)
	}
	var closed map[string]any
	if err := p.dec.Decode(&closed); err != nil {
		p.t.Fatal(err)
	}
	if v, ok := closed["error"]; !ok || v != nil || closed["type"] != "session-close" || closed["session"] != float64(id) {
		p.t.Fatal("no clean session-close")
	}
}

func TestGuidedLogin(t *testing.T) {
	for _, mode := range []string{"claude", "codex", "missing", "failure"} {
		t.Run(mode, func(t *testing.T) {
			m, changes := newManager(t)
			p := startLoginPeer(t, m, mode)
			slot := "claude_work"
			if mode == "codex" {
				slot = mode
			}
			p.open(1, "test-card", slot)
			if mode == "failure" {
				p.finish(1, "reported an error")
				return
			}
			step := p.read(1, kitshn.ChannelStdout)
			if expires, ok := step["expiresAt"].(float64); !ok || expires <= float64(time.Now().UnixMilli()) {
				t.Fatal("bad expiry")
			}
			if mode == "codex" {
				if step["kind"] != "device_code" || step["verificationUrl"] != "https://auth.openai.com/codex/device" || step["userCode"] != "TEST-1234" {
					t.Fatal("bad device step")
				}
			} else {
				if step["kind"] != "pkce_redirect" || step["authUrl"] != "https://claude.ai/oauth/authorize?state=fixture" {
					t.Fatal("bad PKCE step")
				}
				p.stdin(`{"kind":"callback","value":"http://localhost:1/other?code=`)
				p.stdin(`callback-code&state=fixture&extra=ignore"}` + "\n")
			}
			if mode == "missing" {
				p.finish(1, "did not complete")
				return
			}
			p.finish(1, "")
			if len(changes) != 1 {
				t.Fatal("missing change notification")
			}
			if mode == "claude" {
				bindings, err := m.Store.Load()
				if err != nil || !slices.Equal(bindings[slot].Files, []string{"account.json"}) {
					t.Fatal("missing named binding")
				}
			}
		})
	}
}

func TestLoginRefusalsAndCancellation(t *testing.T) {
	m, changes := newManager(t)
	p := startLoginPeer(t, m, "claude")
	p.open(2, "other-card", "claude")
	p.finish(2, "this machine")
	p.open(3, "test-card", "unsupported")
	p.finish(3, "unsupported")
	p.open(1, "test-card", "claude")
	if p.read(1, kitshn.ChannelStdout)["kind"] != "pkce_redirect" {
		t.Fatal("no link")
	}
	p.open(4, "test-card", "claude_work")
	p.finish(4, "already running")
	card := "test-card"
	if _, err := m.HandleLogout(json.RawMessage(`{"cardId":"test-card","slotId":"claude"}`), &card, card); err == nil {
		t.Fatal("logout ran during login")
	}
	p.stdin(`{"kind":"cancel"}` + "\n")
	p.finish(1, "cancelled")
	if len(changes) != 0 {
		t.Fatal("cancelled login signalled success")
	}
}

func TestLoginCallbackAndOriginBoundaries(t *testing.T) {
	for _, raw := range []string{"https://claude.ai.example.invalid/oauth", "https://user@claude.ai/oauth", "http://claude.ai/oauth", "https://claude.ai:443/oauth"} {
		if _, ok := extractAllowedURL(raw, "https://claude.ai"); ok {
			t.Fatal("unexpected login origin")
		}
	}
	query, ok := extractCallbackQuery("callback-code#fixture")
	if !ok || query.Get("code") != "callback-code" || query.Get("state") != "fixture" {
		t.Fatal("code#state was not recognized")
	}
	if _, ok := extractCallbackQuery("one\nsecond#fixture"); ok {
		t.Fatal("accepted multiple lines")
	}
	m, _ := newManager(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	m.ClaudeCallbackPort = ln.Addr().(*net.TCPAddr).Port
	// A rejected loopback callback sends a canonical URL to the helper's manual prompt.
	srv := http.Server{Handler: http.NotFoundHandler()}
	go srv.Serve(ln)
	defer srv.Close()
	var stdin strings.Builder
	m.deliverClaudeCallback(context.Background(), query, &stdin)
	if stdin.String() != "http://"+ln.Addr().String()+"/callback?code=callback-code&state=fixture\n" {
		t.Fatal("wrong manual prompt input")
	}
}

func TestAmbiguousLoginCannotBindBackgroundRefresh(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "a.json", healthy)
	writeFixture(t, dir, "b.json", healthy)
	if newValid, updatedValid, _ := diffAuthFiles(dir, "claude", nil); len(newValid) != 2 || len(updatedValid) != 0 {
		t.Fatalf("expected 2 ambiguous new files, got new=%v updated=%v", newValid, updatedValid)
	}

	// A concurrent background refresh of an existing file must not obscure one newly created login file.
	before := map[string]fileSnapshot{
		"a.json": {modTime: time.Now().Add(-time.Hour), size: 1},
	}
	newValid, updatedValid, allNew := diffAuthFiles(dir, "claude", before)
	if !slices.Equal(newValid, []string{"b.json"}) || !slices.Equal(updatedValid, []string{"a.json"}) || !slices.Equal(allNew, []string{"b.json"}) {
		t.Fatalf("unexpected diff: new=%v updated=%v allNew=%v", newValid, updatedValid, allNew)
	}
}

func TestFailedBindAndStreamEOFBehavior(t *testing.T) {
	// ChannelClose (stdin EOF) must not cancel a codex device-code login.
	t.Run("stdin EOF does not cancel", func(t *testing.T) {
		m, _ := newManager(t)
		p := startLoginPeer(t, m, "codex")
		p.open(1, "test-card", "codex")
		if step := p.read(1, kitshn.ChannelStdout); step["kind"] != "device_code" {
			t.Fatalf("expected device_code, got %+v", step)
		}
		p.send(map[string]any{"type": "session-frame", "session": 1, "frame": kitshn.EncodeFrame(kitshn.ChannelClose, 0, nil)})
		p.finish(1, "")
	})

	// If Bind fails after a new file lands for a named slot, the newly created file is cleaned up so it
	// never silently leaks into the unbound claude pool.
	t.Run("failed bind removes newly created file", func(t *testing.T) {
		m, _ := newManager(t)
		if err := os.MkdirAll(m.AuthDir, 0700); err != nil {
			t.Fatal(err)
		}
		existing := writeFixture(t, m.AuthDir, "existing.json", healthy)
		p := startLoginPeer(t, m, "claude")
		p.open(1, "test-card", "claude_work")
		if step := p.read(1, kitshn.ChannelStdout); step["kind"] != "pkce_redirect" {
			t.Fatalf("expected pkce_redirect, got %+v", step)
		}
		// Corrupt slotStoreFile while login is in flight so Bind fails after the helper writes account.json.
		writeFixture(t, m.DataDir, slotStoreFile, "{")
		p.stdin(`{"kind":"callback","value":"http://localhost:54545/callback?code=callback-code&state=fixture"}` + "\n")
		p.finish(1, "could not be saved")
		if _, err := os.Stat(filepath.Join(m.AuthDir, "account.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("newly created orphan file was not cleaned up after Bind failure")
		}
		if _, err := os.Stat(existing); err != nil {
			t.Fatal("pre-existing auth file was unexpectedly removed")
		}
	})
}
