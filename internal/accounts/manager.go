package accounts

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

const (
	defaultClaudeCallbackPort = 54545
	claudeLoginTimeout        = 6 * time.Minute
	codexLoginTimeout         = 16 * time.Minute
	sessionKeepaliveInterval  = 30 * time.Second
	maxStdinLineBytes         = 16 * 1024
)

var (
	httpsURLPattern   = regexp.MustCompile(`https://[^\s"'<>]+`)
	deviceCodePattern = regexp.MustCompile(`(?i)(?:device code|user code|enter code|one-time code)\s*:\s*([A-Z0-9-]{4,32})`)
)

// CommandFactory constructs the CLIProxyAPI login subprocess (injectable in tests).
type CommandFactory func(ctx context.Context, name string, args ...string) *exec.Cmd

// Manager handles remote guided login Sessions (`claude-proxy.login`) and remote logout ops (`claude-proxy.logout`).
type Manager struct {
	DataDir            string
	AuthDir            string
	CoreBin            string
	ConfigPath         string
	Store              *SlotStore
	OnChanged          func()
	CmdFactory         CommandFactory
	ClaudeCallbackPort int

	mu             sync.Mutex
	activeProvider map[string]bool
}

func NewManager(dataDir, authDir, coreBin, configPath string, store *SlotStore, onChanged func()) *Manager {
	return &Manager{
		DataDir:            dataDir,
		AuthDir:            authDir,
		CoreBin:            coreBin,
		ConfigPath:         configPath,
		Store:              store,
		OnChanged:          onChanged,
		ClaudeCallbackPort: defaultClaudeCallbackPort,
		activeProvider:     map[string]bool{},
	}
}

func (m *Manager) acquireProvider(provider string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeProvider == nil {
		m.activeProvider = map[string]bool{}
	}
	if m.activeProvider[provider] {
		return false
	}
	m.activeProvider[provider] = true
	return true
}

func (m *Manager) releaseProvider(provider string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.activeProvider, provider)
}

func (m *Manager) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	if m.CmdFactory != nil {
		return m.CmdFactory(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...)
}

func (m *Manager) callbackPort() int {
	if m.ClaudeCallbackPort > 0 {
		return m.ClaudeCallbackPort
	}
	return defaultClaudeCallbackPort
}

var callbackClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type slotInput struct {
	CardID string `json:"cardId"`
	SlotID string `json:"slotId"`
}

// HandleLoginSession drives a guided remote OAuth login over a kitshn Session (stream 0 NDJSON).
func (m *Manager) HandleLoginSession(ctx context.Context, session *kitshn.SessionHandle, expectedCardID string) {
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = session.Close(closeCtx, "")
		cancel()
	}()

	sendJSON := func(msg map[string]any) {
		raw, err := json.Marshal(msg)
		if err != nil {
			return
		}
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = session.SendStdout(writeCtx, append(raw, '\n'))
		cancel()
	}
	fail := func(message string) {
		sendJSON(map[string]any{"kind": "error", "message": message})
		exitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = session.SendExit(exitCtx, 1, "")
		cancel()
	}

	select {
	case <-session.Done():
		return
	default:
	}
	if session.Op != LoginOp {
		fail("unsupported login session op")
		return
	}
	if session.CardID == nil || expectedCardID == "" || *session.CardID != expectedCardID {
		fail("claude-proxy.login reaches only this machine's claude-proxy card")
		return
	}
	var input slotInput
	if err := json.Unmarshal(session.Input, &input); err != nil {
		fail("login input must be a JSON object with cardId and slotId")
		return
	}
	if input.CardID != expectedCardID {
		fail("login cardId does not match this machine's card")
		return
	}
	if !kitshn.ValidAccountSlotID(input.SlotID) {
		fail("invalid account slotId")
		return
	}
	bindings, err := m.Store.Load()
	if err != nil {
		fail("could not read account slot bindings")
		return
	}
	provider, ok := ProviderForSlot(input.SlotID, bindings)
	if !ok {
		fail("unsupported account slot, use a claude or codex slot")
		return
	}
	if !m.acquireProvider(provider) {
		fail(fmt.Sprintf("another %s account operation is already running on this machine", provider))
		return
	}
	defer m.releaseProvider(provider)

	if _, err := os.Stat(m.CoreBin); err != nil {
		fail("local CLIProxyAPI binary is missing on this machine")
		return
	}
	if _, err := os.Stat(m.ConfigPath); err != nil {
		fail("local CLIProxyAPI config.yaml is missing on this machine")
		return
	}

	timeout := claudeLoginTimeout
	args := []string{"-config", m.ConfigPath, "-claude-login", "-no-browser"}
	if provider == ProviderCodex {
		timeout = codexLoginTimeout
		args = []string{"-config", m.ConfigPath, "-codex-device-login", "-no-browser"}
	}

	if err := os.MkdirAll(m.AuthDir, 0700); err != nil {
		fail("could not create the local auth directory")
		return
	}
	before, err := snapshotAuthFiles(m.AuthDir)
	if err != nil {
		fail("could not inspect the local auth directory")
		return
	}

	runCtx, cancelRun := context.WithTimeout(ctx, timeout)
	defer cancelRun()

	cmd := m.command(runCtx, m.CoreBin, args...)
	cmd.Dir = m.DataDir
	stdinRead, stdinPipe, err := os.Pipe()
	if err != nil {
		fail("could not open login helper stdin")
		return
	}
	defer stdinPipe.Close()
	cmd.Stdin = stdinRead
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		_ = stdinRead.Close()
		fail("could not open login helper output pipe")
		return
	}
	defer outRead.Close()
	cmd.Stdout = outWrite
	cmd.Stderr = outWrite

	err = cmd.Start()
	// Close the parent's copies of child descriptors even if Start failed.
	_ = stdinRead.Close()
	_ = outWrite.Close()
	if err != nil {
		fail("could not start local CLIProxyAPI login helper")
		return
	}

	// Continue accepting cancellation even if callback delivery blocks.
	var callbackReady atomic.Bool
	inputDone := make(chan bool, 1)
	go func() {
		cancelled := m.readLoginInput(runCtx, session, &callbackReady, stdinPipe)
		if cancelled {
			cancelRun()
		}
		inputDone <- cancelled
	}()

	// Scan login helper output for auth URL / device code and completion markers.
	var (
		sentStep   bool
		deviceURL  string
		deviceCode string
		sawSuccess bool
		sawFailure string
	)
	scanner := bufio.NewScanner(outRead)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "authentication successful") || strings.Contains(lower, "login successful") {
			sawSuccess = true
		}
		if sawFailure == "" && (strings.Contains(lower, "authentication failed") ||
			strings.Contains(lower, "login failed") ||
			strings.Contains(lower, "already in use") ||
			(strings.Contains(lower, "port ") && strings.Contains(lower, "in use")) ||
			strings.Contains(lower, "timed out") ||
			strings.Contains(lower, "timeout waiting") ||
			strings.Contains(lower, "state mismatch")) {
			sawFailure = sanitizeLoginError(line)
		}

		if sentStep {
			continue
		}
		if provider == ProviderClaude {
			if authURL, ok := extractAllowedURL(line, "https://claude.ai"); ok {
				callbackReady.Store(true)
				sentStep = true
				sendJSON(map[string]any{
					"kind":      "pkce_redirect",
					"authUrl":   authURL,
					"hint":      "Sign in on claude.ai, then copy the localhost callback URL from your browser address bar and paste it below.",
					"expiresAt": time.Now().Add(5 * time.Minute).UnixMilli(),
				})
			}
		} else if provider == ProviderCodex {
			if u, ok := extractAllowedURL(line, "https://auth.openai.com"); ok {
				deviceURL = u
			}
			if match := deviceCodePattern.FindStringSubmatch(line); len(match) == 2 {
				deviceCode = strings.TrimSpace(match[1])
			}
			if deviceURL != "" && deviceCode != "" {
				sentStep = true
				sendJSON(map[string]any{
					"kind":            "device_code",
					"verificationUrl": deviceURL,
					"userCode":        deviceCode,
					"expiresAt":       time.Now().Add(15 * time.Minute).UnixMilli(),
				})
			}
		}
	}

	if scanner.Err() != nil {
		// Stop a helper that could otherwise block filling the unread pipe.
		sawFailure = "could not read the sign-in helper response"
		cancelRun()
	}
	waitErr := cmd.Wait()
	cancelRun()
	cancelledByUser := <-inputDone

	// CLIProxyAPI can exit zero on failure. A log message alone proves no
	// durable effect, and a background refresh alone proves no login.
	newValid, updatedValid, allNew := diffAuthFiles(m.AuthDir, provider, before)
	// Clean up a newly landed file only when attribution is unambiguous (exactly one new file);
	// if multiple new files appeared concurrently, leave them alone rather than deleting an unrelated sign-in.
	cleanupNewFile := func() {
		if len(allNew) != 1 || !validAuthFileName(allNew[0]) {
			return
		}
		full := filepath.Join(m.AuthDir, allNew[0])
		info, err := os.Lstat(full)
		if err == nil && info.Mode().IsRegular() {
			_ = os.Remove(full)
		}
	}
	var changedFile string
	if len(newValid) == 1 {
		changedFile = newValid[0]
	} else if len(newValid) == 0 && len(updatedValid) == 1 {
		changedFile = updatedValid[0]
	}

	if cancelledByUser || ctx.Err() != nil {
		cleanupNewFile()
		fail("sign-in was cancelled")
		return
	}
	if waitErr == nil && sentStep && (sawSuccess || len(newValid) == 1) && sawFailure == "" && changedFile != "" {
		if err := m.Store.Bind(input.SlotID, provider, changedFile); err != nil {
			cleanupNewFile()
			fail("local sign-in completed but the account slot could not be saved")
			return
		}
		if m.OnChanged != nil {
			m.OnChanged()
		}
		sendJSON(map[string]any{"kind": "done"})
		exitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = session.SendExit(exitCtx, 0, "")
		cancel()
		return
	}

	cleanupNewFile()
	if sawFailure != "" {
		fail(sawFailure)
		return
	}
	if !sentStep {
		fail(fmt.Sprintf("%s login helper exited before producing a sign-in link", provider))
		return
	}
	fail(fmt.Sprintf("%s sign-in did not complete; start again", provider))
}

// readLoginInput returns true when the peer cancels or the stream cannot continue.
func (m *Manager) readLoginInput(ctx context.Context, session *kitshn.SessionHandle, ready *atomic.Bool, stdin io.Writer) bool {
	ticker := time.NewTicker(sessionKeepaliveInterval)
	defer ticker.Stop()
	var (
		buf      []byte
		inFlight atomic.Bool
	)
	for {
		select {
		case <-ctx.Done():
			return false
		case <-session.Done():
			return true
		case <-ticker.C:
			kaCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := session.SendKeepalive(kaCtx)
			cancel()
			if err != nil {
				return true
			}
		case frame := <-session.Incoming():
			if frame.Stream != 0 {
				continue
			}
			switch frame.Channel {
			case kitshn.ChannelSignal:
				return true
			case kitshn.ChannelClose:
				// Stdin EOF is normal for non-interactive or device-code clients; wait for helper completion.
				continue
			case kitshn.ChannelStdin:
				if len(buf)+len(frame.Payload) > maxStdinLineBytes {
					return true
				}
				buf = append(buf, frame.Payload...)
				for {
					idx := slices.Index(buf, '\n')
					if idx < 0 {
						break
					}
					line := buf[:idx]
					buf = buf[idx+1:]
					var msg struct{ Kind, Value string }
					if json.Unmarshal(line, &msg) != nil {
						continue
					}
					switch msg.Kind {
					case "cancel":
						return true
					case "callback":
						if query, ok := extractCallbackQuery(msg.Value); ok && ready.Load() && inFlight.CompareAndSwap(false, true) {
							go func(q url.Values) {
								defer inFlight.Store(false)
								m.deliverClaudeCallback(ctx, q, stdin)
							}(query)
						}
					}
				}
			}
		}
	}
}

// deliverClaudeCallback forwards a pasted localhost callback URL (or `code#state`) directly to
// CLIProxyAPI's local OAuth callback listener on `127.0.0.1:<port>/callback`, falling back to stdin.
// It NEVER dials any host or port taken from user input (hardcoded loopback target).
func (m *Manager) deliverClaudeCallback(ctx context.Context, query url.Values, stdin io.Writer) {
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/callback?%s", m.callbackPort(), query.Encode())
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err == nil {
		res, err := callbackClient.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode >= 200 && res.StatusCode < 400 {
				return
			}
		}
	}
	// The manual prompt gets the same canonical loopback URL, never a caller-selected target.
	if ctx.Err() == nil {
		_, _ = io.WriteString(stdin, endpoint+"\n")
	}
}

func extractCallbackQuery(raw string) (url.Values, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00") {
		return nil, false
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.RawQuery != "" {
		q := parsed.Query()
		if q.Get("code") != "" || q.Get("error") != "" {
			clean := url.Values{}
			for _, key := range []string{"code", "state", "error", "error_description"} {
				if v := q.Get(key); v != "" {
					clean.Set(key, v)
				}
			}
			return clean, true
		}
	}
	// Support Anthropic's `code#state` copy-paste form.
	if code, state, ok := strings.Cut(raw, "#"); ok && code != "" && state != "" && !strings.ContainsAny(raw, " \t/") {
		clean := url.Values{}
		clean.Set("code", code)
		clean.Set("state", state)
		return clean, true
	}
	return nil, false
}

func extractAllowedURL(line, requiredOrigin string) (string, bool) {
	for _, candidate := range httpsURLPattern.FindAllString(line, -1) {
		candidate = strings.TrimRight(candidate, ".,);]")
		parsed, err := url.Parse(candidate)
		if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Host == "" {
			continue
		}
		origin := "https://" + strings.ToLower(parsed.Host)
		if origin == requiredOrigin {
			return parsed.String(), true
		}
	}
	return "", false
}

func sanitizeLoginError(line string) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "in use"):
		return "The local OAuth callback port is already in use on this machine."
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out"):
		return "The sign-in timed out before completing."
	case strings.Contains(lower, "state mismatch"):
		return "The callback state did not match this sign-in session. Start again."
	default:
		return "The local sign-in helper reported an error. Check local logs or start again."
	}
}

type fileSnapshot struct {
	modTime time.Time
	size    int64
}

func snapshotAuthFiles(authDir string) (map[string]fileSnapshot, error) {
	if info, err := os.Lstat(authDir); err != nil || !info.IsDir() {
		return nil, errors.New("invalid auth directory")
	}
	snap := map[string]fileSnapshot{}
	entries, err := os.ReadDir(authDir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !validAuthFileName(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(authDir, name))
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		snap[name] = fileSnapshot{modTime: info.ModTime(), size: info.Size()}
	}
	return snap, nil
}

// diffAuthFiles compares authDir against the pre-login snapshot, separating newly created valid files
// from modified pre-existing ones (so a concurrent refresh cannot obscure a newly created login file)
// and listing all newly created provider files so failed/cancelled logins can clean them up.
func diffAuthFiles(authDir, provider string, before map[string]fileSnapshot) (newValid, updatedValid, allNew []string) {
	statuses, _, err := ScanAuthDir(authDir)
	if err != nil {
		return nil, nil, nil
	}
	now := time.Now()
	for _, st := range statuses {
		if st.Provider != provider {
			continue
		}
		info, err := os.Lstat(filepath.Join(authDir, st.FileName))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		prev, existed := before[st.FileName]
		if !existed {
			allNew = append(allNew, st.FileName)
		}
		if st.Disabled || (st.ExpiredAt != nil && !st.ExpiredAt.After(now)) {
			continue
		}
		if !existed {
			newValid = append(newValid, st.FileName)
		} else if info.ModTime().After(prev.modTime) || info.Size() != prev.size {
			updatedValid = append(updatedValid, st.FileName)
		}
	}
	return newValid, updatedValid, allNew
}

// HandleLogout removes the local OAuth auth file(s) for slotID inside authDir and triggers an issue refresh.
func (m *Manager) HandleLogout(rawInput json.RawMessage, cardID *string, expectedCardID string) (map[string]any, error) {
	if cardID == nil || expectedCardID == "" || *cardID != expectedCardID {
		return nil, errors.New("claude-proxy.logout reaches only this machine's claude-proxy card")
	}
	var input slotInput
	if err := json.Unmarshal(rawInput, &input); err != nil {
		return nil, errors.New("logout input must be a JSON object with cardId and slotId")
	}
	if input.CardID != expectedCardID {
		return nil, errors.New("logout cardId does not match this machine's card")
	}
	if !kitshn.ValidAccountSlotID(input.SlotID) {
		return nil, errors.New("invalid account slotId")
	}
	provider, ok := ProviderForSlot(input.SlotID, nil)
	if !ok {
		return nil, errors.New("unsupported account slot")
	}
	if !m.acquireProvider(provider) {
		return nil, errors.New("another operation is running for this provider")
	}
	defer m.releaseProvider(provider)
	bindings, err := m.Store.Load()
	if err != nil {
		return nil, errors.New("could not read account slot bindings")
	}
	statuses, _, err := ScanAuthDir(m.AuthDir)
	if err != nil {
		return nil, errors.New("could not inspect local auth directory")
	}

	bound := boundFiles(bindings)
	removed := 0
	if m.OnChanged != nil {
		defer m.OnChanged()
	}
	for _, st := range statuses {
		if st.Provider != provider {
			continue
		}
		if IsPoolSlot(input.SlotID) {
			if bound[st.FileName] {
				continue
			}
		} else if !slices.Contains(bindings[input.SlotID].Files, st.FileName) {
			continue
		}
		full := filepath.Join(m.AuthDir, st.FileName)
		info, err := os.Lstat(full)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || os.Remove(full) != nil {
			return nil, errors.New("could not remove local account file")
		}
		removed++
	}
	if err := m.Store.Clear(input.SlotID, provider); err != nil {
		return nil, errors.New("could not clear account slot binding")
	}
	return map[string]any{"slotId": input.SlotID, "removed": removed}, nil
}
