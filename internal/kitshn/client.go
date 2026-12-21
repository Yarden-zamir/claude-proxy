// Package kitshn speaks kitshn v3 (protocol 4.8.0) directly over the daemon's
// local plugins.sock (newline-delimited JSON).
package kitshn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
)

const Provider = "claude-proxy"
const Capability = "external:" + Provider

var ErrDisconnected = errors.New("Kitshn plugin socket is disconnected")

// IdentityHeaders are the Cloudflare Access headers that daemon v3 `check` verifies.
var IdentityHeaders = []string{
	"cf-access-jwt-assertion",
	"cf-access-client-id",
	"cf-access-client-secret",
	"cookie",
}

type Peer struct {
	CardID       string   `json:"cardId"`
	MachineID    string   `json:"machineId"`
	Address      string   `json:"address"`
	Capabilities []string `json:"capabilities"`
}

type Registration struct {
	Protocol        string
	LinkSocket      string
	MachineID       string
	Server          string
	Peers           []Peer
	ProtocolWarning string
}

type Event struct {
	Type    string          `json:"type"`
	Blob    json.RawMessage `json:"blob,omitempty"`
	Rev     *string         `json:"rev,omitempty"`
	CardIDs []string        `json:"cardIds,omitempty"`
	Peers   []Peer          `json:"peers,omitempty"`
}

type Visitor struct {
	LeafID     string `json:"leafId"`
	Verifier   string `json:"verifier"`
	ExternalID string `json:"externalId"`
	Passkey    bool   `json:"passkey"`
}

type CheckResult struct {
	Allowed bool     `json:"allowed"`
	Visitor *Visitor `json:"visitor"`
	Reason  *string  `json:"reason"`
}

// OpSpec is one op that the plugin registers (OpSpec in daemon v3 protocol.ts).
type OpSpec struct {
	Name  string `json:"name"`
	Mode  string `json:"mode"`
	Level string `json:"level"`
	Ask   *OpAsk `json:"ask,omitempty"`
}

// OpAsk is the text that an approver reads, and the top-level input fields that the approval page hides.
type OpAsk struct {
	Text   string   `json:"text"`
	Secret []string `json:"secret,omitempty"`
}

// IssueDecl declares one custom `<plugin>.<kind>` Health issue in the plugin manifest (protocol 4.6+).
type IssueDecl struct {
	Kind            string `json:"kind"`
	Label           string `json:"label"`
	DefaultSeverity string `json:"defaultSeverity"`
}

// Manifest is the registration payload of an external plugin (`ExternalManifest` in protocol.ts).
type Manifest struct {
	Ops         []OpSpec
	Issues      []IssueDecl
	AuthOrigins []string
}

// CardIssue is one active issue reported for a card over `plugins.sock` `card-issue`.
type CardIssue struct {
	Kind      string `json:"kind"`
	Severity  string `json:"severity"`
	SlotID    string `json:"slotId,omitempty"`
	Since     int64  `json:"since"`
	ExpiresAt *int64 `json:"expiresAt,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// MaxCardIssuesPerCard matches kitshn's CARD_ISSUE_MAX_PER_CARD.
const MaxCardIssuesPerCard = 8

// MaxCardIssueDetailRunes matches kitshn's CARD_ISSUE_DETAIL_MAX.
const MaxCardIssueDetailRunes = 200

// SanitizeIssueDetail strips control characters and clips to MaxCardIssueDetailRunes.
func SanitizeIssueDetail(text string) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(text) {
		if unicode.IsControl(r) {
			r = ' '
		}
		if count >= MaxCardIssueDetailRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// Caller is the verified member that called an op; the Worker checked its level before it sent the op.
type Caller struct {
	LeafID     string `json:"leafId"`
	Verifier   string `json:"verifier"`
	ExternalID string `json:"externalId"`
}

// Op is an `op` frame of the daemon. The plugin answers it once with Reply.
type Op struct {
	ID     string          `json:"id"`
	Op     string          `json:"op"`
	CardID *string         `json:"cardId"`
	Caller Caller          `json:"caller"`
	Input  json.RawMessage `json:"input"`
}

type writeRequest struct {
	ctx   context.Context
	frame []byte
	// written gets the write outcome when it is not nil.
	written chan error
}

type Client struct {
	input        io.WriteCloser
	output       io.ReadCloser
	stop         func()
	done         chan struct{}
	events       chan Event
	ops          chan Op
	sessionOpens chan *SessionHandle
	writes       chan writeRequest
	closeOnce    sync.Once
	sequence     atomic.Uint64
	legacyDaemon atomic.Bool
	mu           sync.Mutex
	pending      map[string]chan json.RawMessage
	sessions     map[int]*SessionHandle
}

// Start dials the kitshn daemon v3 plugin socket (KITSHN_PLUGINS_SOCKET or the
// platform default). The legacy executable argument is accepted for flag compatibility.
func Start(ctx context.Context, _ string) (*Client, error) {
	path, err := DefaultPluginsSocket()
	if err != nil {
		return nil, err
	}
	return StartAt(ctx, path)
}

// StartAt dials a specific plugin socket path.
func StartAt(ctx context.Context, socketPath string) (*Client, error) {
	conn, err := dialPluginsSocket(ctx, socketPath)
	if err != nil {
		return nil, errors.New("cannot connect to Kitshn plugins.sock")
	}
	client := newClient(conn, conn, func() { _ = conn.Close() })
	go func() {
		select {
		case <-ctx.Done():
			client.Close()
		case <-client.done:
		}
	}()
	return client, nil
}

func newClient(input io.WriteCloser, output io.ReadCloser, stop func()) *Client {
	client := &Client{
		input:        input,
		output:       output,
		stop:         stop,
		done:         make(chan struct{}),
		events:       make(chan Event, 32),
		ops:          make(chan Op, 8),
		sessionOpens: make(chan *SessionHandle, 8),
		writes:       make(chan writeRequest, 64),
		pending:      make(map[string]chan json.RawMessage),
		sessions:     make(map[int]*SessionHandle),
	}
	go client.read()
	go client.write()
	return client
}

func (c *Client) Done() <-chan struct{} { return c.done }
func (c *Client) Events() <-chan Event  { return c.events }

// Ops yields the `op` frames of the daemon. Each one needs exactly one Reply.
func (c *Client) Ops() <-chan Op { return c.ops }

// Sessions yields each `session-open` opened by the daemon for a `session` op.
func (c *Client) Sessions() <-chan *SessionHandle { return c.sessionOpens }

func (c *Client) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *Client) removeSession(id int, handle *SessionHandle) {
	c.mu.Lock()
	if c.sessions[id] == handle {
		delete(c.sessions, id)
	}
	c.mu.Unlock()
}

func (c *Client) writeMessage(ctx context.Context, message map[string]any) error {
	frame, err := json.Marshal(message)
	if err != nil {
		return errors.New("invalid Kitshn message")
	}
	written := make(chan error, 1)
	select {
	case c.writes <- writeRequest{ctx: ctx, frame: append(frame, '\n'), written: written}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return ErrDisconnected
	}
	select {
	case err := <-written:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return ErrDisconnected
	}
}

// Reply sends the `result` of an op and returns once the frame is written to the socket, so a caller can
// restart the process right after it without losing the answer. A nil failure answers ok with data.
func (c *Client) Reply(ctx context.Context, id string, data any, failure error) error {
	message := map[string]any{"type": "result", "id": id, "ok": failure == nil}
	if failure == nil {
		message["data"] = data
	} else {
		text := failure.Error()
		if text == "" {
			text = "the op failed"
		}
		if len(text) > 4096 { // The daemon takes an error text of at most 4096 characters.
			text = text[:4096]
		}
		message["error"] = text
	}
	return c.writeMessage(ctx, message)
}

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.done)
		c.mu.Lock()
		for id, session := range c.sessions {
			delete(c.sessions, id)
			session.markClosed()
		}
		c.mu.Unlock()
		if c.stop != nil {
			c.stop()
		}
		_ = c.input.Close()
		_ = c.output.Close()
	})
}

// Call sends one plugin-socket request and waits for its matching `reply` frame.
func (c *Client) Call(ctx context.Context, kind string, fields map[string]any) (json.RawMessage, error) {
	id := "q" + strconv.FormatUint(c.sequence.Add(1), 10)
	message := make(map[string]any, len(fields)+2)
	for key, value := range fields {
		message[key] = value
	}
	message["id"], message["type"] = id, kind
	frame, err := json.Marshal(message)
	if err != nil {
		return nil, errors.New("invalid Kitshn request")
	}
	reply := make(chan json.RawMessage, 1)
	c.mu.Lock()
	c.pending[id] = reply
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, id); c.mu.Unlock() }()
	select {
	case c.writes <- writeRequest{ctx: ctx, frame: append(frame, '\n')}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, ErrDisconnected
	}
	select {
	case raw := <-reply:
		var answer struct {
			Type  string          `json:"type"`
			OK    bool            `json:"ok"`
			Data  json.RawMessage `json:"data"`
			Error string          `json:"error"`
			Code  string          `json:"code"`
		}
		if json.Unmarshal(raw, &answer) != nil || answer.Type != "reply" {
			return nil, errors.New("Kitshn returned an invalid reply")
		}
		if !answer.OK {
			if answer.Error != "" {
				return nil, RefusedError{Reason: answer.Error, Code: answer.Code}
			}
			return nil, errors.New("Kitshn refused the request")
		}
		return answer.Data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, ErrDisconnected
	}
}

func (c *Client) write() {
	for {
		select {
		case <-c.done:
			return
		case request := <-c.writes:
			if err := request.ctx.Err(); err != nil {
				if request.written != nil {
					request.written <- err
				}
				continue
			}
			_, err := io.Copy(c.input, bytes.NewReader(request.frame))
			if request.written != nil {
				request.written <- err
			}
			if err != nil {
				c.Close()
				return
			}
		}
	}
}

func (c *Client) read() {
	defer c.Close()
	scanner := bufio.NewScanner(c.output)
	// Matches daemon v3 MAX_LINE_BYTES (1 MiB).
	scanner.Buffer(make([]byte, 4096), 1024*1024+1)
	for scanner.Scan() {
		var message struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if json.Unmarshal(scanner.Bytes(), &message) != nil {
			return
		}
		if message.Type == "reply" && message.ID != "" {
			c.mu.Lock()
			reply := c.pending[message.ID]
			delete(c.pending, message.ID)
			c.mu.Unlock()
			if reply != nil {
				reply <- append(json.RawMessage(nil), scanner.Bytes()...)
			}
			continue
		}
		switch message.Type {
		case "op":
			var op Op
			if json.Unmarshal(scanner.Bytes(), &op) != nil || op.ID == "" {
				return
			}
			select {
			case c.ops <- op:
			case <-c.done:
				return
			default:
				// Every op needs an answer, so a full queue answers at once instead of leaving the caller waiting.
				go func() {
					_ = c.Reply(context.Background(), op.ID, nil, errors.New("claude-proxy is busy with other ops; try again"))
				}()
			}
		case "session-open":
			var open struct {
				Session int             `json:"session"`
				Op      string          `json:"op"`
				CardID  *string         `json:"cardId"`
				Caller  Caller          `json:"caller"`
				Input   json.RawMessage `json:"input"`
			}
			if json.Unmarshal(scanner.Bytes(), &open) != nil || open.Session <= 0 || open.Op == "" {
				return
			}
			handle := &SessionHandle{
				ID:       open.Session,
				Op:       open.Op,
				CardID:   open.CardID,
				Caller:   open.Caller,
				Input:    open.Input,
				client:   c,
				incoming: make(chan SessionFrame, 64),
				done:     make(chan struct{}),
			}
			c.mu.Lock()
			if c.sessions[open.Session] != nil || c.isClosed() {
				c.mu.Unlock()
				return
			}
			c.sessions[open.Session] = handle
			c.mu.Unlock()
			select {
			case c.sessionOpens <- handle:
			case <-c.done:
				return
			default:
				go func() {
					_ = handle.Close(context.Background(), "claude-proxy is busy with other sessions; try again")
				}()
			}
		case "session-frame":
			var msg struct {
				Session int    `json:"session"`
				Frame   string `json:"frame"`
			}
			if json.Unmarshal(scanner.Bytes(), &msg) != nil || msg.Session <= 0 {
				return
			}
			raw, err := base64.StdEncoding.DecodeString(msg.Frame)
			if err != nil {
				return
			}
			decoded, err := DecodeFrame(raw)
			if err != nil {
				return
			}
			c.mu.Lock()
			handle := c.sessions[msg.Session]
			c.mu.Unlock()
			if handle == nil {
				continue
			}
			select {
			case handle.incoming <- decoded:
			case <-handle.done:
			case <-c.done:
				return
			default:
				go func() {
					_ = handle.Close(context.Background(), "session input buffer overflow")
				}()
			}
		case "session-close":
			var msg struct {
				Session int `json:"session"`
			}
			if json.Unmarshal(scanner.Bytes(), &msg) != nil {
				return
			}
			c.mu.Lock()
			handle := c.sessions[msg.Session]
			delete(c.sessions, msg.Session)
			c.mu.Unlock()
			if handle != nil {
				handle.markClosed()
			}
		case "state", "grants-changed", "reach-changed":
			var event Event
			if json.Unmarshal(scanner.Bytes(), &event) != nil {
				return
			}
			select {
			case c.events <- event:
			case <-c.done:
				return
			default:
				return // Losing a revocation or state push must disconnect, never silently drop it.
			}
		}
	}
}

// Register queries daemon status (for machineId and server) and registers the
// claude-proxy plugin and its ops over plugins.sock.
func (c *Client) Register(ctx context.Context, ops []OpSpec) (Registration, error) {
	return c.RegisterManifest(ctx, Manifest{Ops: ops})
}

// RegisterManifest registers claude-proxy with its ops, and — on daemons speaking protocol 4.6+ — its declared
// custom issue kinds and guided-login auth origins.
func (c *Client) RegisterManifest(ctx context.Context, manifest Manifest) (Registration, error) {
	statusRaw, err := c.Call(ctx, "status", nil)
	if err != nil {
		return Registration{}, err
	}
	var status struct {
		Protocol  string `json:"protocol"`
		MachineID string `json:"machineId"`
		Server    string `json:"server"`
	}
	if json.Unmarshal(statusRaw, &status) != nil || status.MachineID == "" {
		return Registration{}, errors.New("Kitshn daemon status missing machineId")
	}
	c.legacyDaemon.Store(!SpeaksAccounts(status.Protocol))
	warning, err := matchDaemon(status.Protocol)
	if err != nil {
		return Registration{}, err
	}

	fields := map[string]any{
		"plugin":  Provider,
		"version": Protocol,
		"ops":     append([]OpSpec{}, manifest.Ops...),
	}
	// Protocol 4.6+ adds `issues` and `authOrigins` to `register` (older daemons reject excess properties).
	if SpeaksAccounts(status.Protocol) {
		if len(manifest.Issues) > 0 {
			fields["issues"] = append([]IssueDecl{}, manifest.Issues...)
		}
		if len(manifest.AuthOrigins) > 0 {
			fields["authOrigins"] = append([]string{}, manifest.AuthOrigins...)
		}
	}
	regRaw, err := c.Call(ctx, "register", fields)
	if err != nil {
		return Registration{}, err
	}
	var reg struct {
		Protocol   string `json:"protocol"`
		LinkSocket string `json:"linkSocket"`
		Peers      []Peer `json:"peers"`
	}
	if json.Unmarshal(regRaw, &reg) != nil || reg.Protocol == "" {
		return Registration{}, errors.New("Kitshn did not accept the proxy plugin")
	}
	if w, err := matchDaemon(reg.Protocol); err != nil {
		return Registration{}, err
	} else if warning == "" {
		warning = w
	}
	return Registration{
		Protocol:        reg.Protocol,
		LinkSocket:      reg.LinkSocket,
		MachineID:       status.MachineID,
		Server:          status.Server,
		Peers:           reg.Peers,
		ProtocolWarning: warning,
	}, nil
}

// StateInit persists initial placement state only when Kitshn has no stored revision yet (expectedRev: null).
// Returns (true, nil) when initialized, (false, nil) when Kitshn already had a revision.
func (c *Client) StateInit(ctx context.Context, blob any) (bool, error) {
	_, err := c.Call(ctx, "state-set", map[string]any{"blob": blob, "expectedRev": nil})
	if err != nil {
		if refused := (RefusedError{}); errors.As(err, &refused) && strings.Contains(refused.Reason, "is at revision") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Check asks daemon v3 whether the visitor carrying headers holds level on cardID.
func (c *Client) Check(ctx context.Context, cardID string, headers map[string]string) (CheckResult, error) {
	raw, err := c.Call(ctx, "check", map[string]any{
		"cardId":  cardID,
		"headers": headers,
		"level":   "view",
	})
	if err != nil {
		return CheckResult{}, err
	}
	var result CheckResult
	if json.Unmarshal(raw, &result) != nil {
		return CheckResult{}, errors.New("Kitshn returned an unreadable check result")
	}
	return result, nil
}

// CheckAccountUse verifies an audience-bound attestation (`aud: accounts:<cardId>`) for `accounts.use.<slotID>`
// locally against the daemon's leased `clientGrants` without calling the Worker.
func (c *Client) CheckAccountUse(ctx context.Context, cardID, slotID, attest string) (CheckResult, error) {
	if c.legacyDaemon.Load() || !ValidAccountSlotID(slotID) || attest == "" || len(attest) > maxAttestBytes {
		return CheckResult{Allowed: false}, nil
	}
	raw, err := c.Call(ctx, "check", map[string]any{
		"cardId":  cardID,
		"headers": map[string]string{},
		"level":   "use",
		"op":      "accounts.use." + slotID,
		"attest":  attest,
	})
	if err != nil {
		return CheckResult{}, err
	}
	var result CheckResult
	if json.Unmarshal(raw, &result) != nil {
		return CheckResult{}, errors.New("Kitshn returned an unreadable check result")
	}
	return result, nil
}

// ReportCardIssues reports the full active issue list of cardID over `plugins.sock` `card-issue`.
// Passing nil or an empty slice clears all issues reported by this plugin for cardID.
func (c *Client) ReportCardIssues(ctx context.Context, cardID string, issues []CardIssue) error {
	if cardID == "" {
		return errors.New("card-issue requires a cardId")
	}
	clean := make([]CardIssue, 0, min(len(issues), MaxCardIssuesPerCard))
	for _, issue := range issues {
		if len(clean) >= MaxCardIssuesPerCard {
			break
		}
		item := CardIssue{
			Kind:      issue.Kind,
			Severity:  issue.Severity,
			SlotID:    issue.SlotID,
			Since:     issue.Since,
			ExpiresAt: issue.ExpiresAt,
			Detail:    SanitizeIssueDetail(issue.Detail),
		}
		clean = append(clean, item)
	}
	_, err := c.Call(ctx, "card-issue", map[string]any{
		"cardId": cardID,
		"issues": clean,
	})
	return err
}

// EndpointHostname derives the tunnel hostname for this machine from the kitshn server URL.
func EndpointHostname(serverURL, machineID string) string {
	parsed, err := url.Parse(serverURL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	parts := strings.Split(parsed.Hostname(), ".")
	if len(parts) < 2 {
		return ""
	}
	zone := strings.Join(parts[1:], ".")
	return fmt.Sprintf("claude-proxy-%s.%s", machineID, zone)
}

// EndpointConfig describes only the proxy capability. The owner controls the card name.
func EndpointConfig(status, hostname string) map[string]any {
	body := map[string]any{"status": status}
	if hostname != "" {
		body["address"] = hostname
	}
	return body
}

func (c *Client) setCapability(ctx context.Context, cardID string, data map[string]any) error {
	_, err := c.Call(ctx, "call-op", map[string]any{
		"op":    "card.set_capability",
		"input": map[string]any{"cardId": cardID, "capability": Capability, "config": data},
	})
	return err
}

func isNotFound(err error) bool {
	refused := RefusedError{}
	return errors.As(err, &refused) && refused.Code == "not-found"
}

// SetState writes the machine scope of this plugin's kitshn state. The daemon pushes it back as a `state` event.
func (c *Client) SetState(ctx context.Context, blob any) error {
	_, err := c.Call(ctx, "state-set", map[string]any{"blob": blob, "scope": "machine"})
	return err
}

// EnsureCard updates the capability on this machine or creates a private card when cardID is empty or kitshn
// has no such card. It returns the card ID in use, which the caller persists before it calls Expose.
// Every machine keeps one card, publishing or not: `claude-proxy.deploy` reaches a machine only through a card
// with the proxy capability placed on it.
func (c *Client) EnsureCard(ctx context.Context, cardID, machineID string, body map[string]any) (string, error) {
	if cardID != "" {
		err := c.setCapability(ctx, cardID, body)
		if isNotFound(err) {
			cardID = "" // The owner deleted the card: create a new one.
		} else if err != nil {
			return cardID, err
		}
	}
	if cardID == "" {
		// A bare plugin call may create only a card with only its own capability, in Private, on its own machine.
		raw, err := c.Call(ctx, "call-op", map[string]any{
			"op":    "card.create",
			"input": map[string]any{"name": "Claude proxy", "roomId": "private", "placeId": machineID, "capabilities": map[string]any{Capability: body}},
		})
		if err != nil {
			return "", err
		}
		var created struct {
			CardID string `json:"cardId"`
		}
		if json.Unmarshal(raw, &created) != nil || created.CardID == "" {
			return "", errors.New("Kitshn card.create returned no cardId")
		}
		cardID = created.CardID
	}
	return cardID, nil
}

// Expose sends the tunnel exposure of the loopback port through the card cardID.
func (c *Client) Expose(ctx context.Context, cardID, machineID, serverURL string, port int) error {
	hostname := EndpointHostname(serverURL, machineID)
	if hostname == "" {
		return nil
	}
	_, err := c.Call(ctx, "expose", map[string]any{
		"exposures": []any{
			map[string]any{
				"kind":     "tunnel",
				"cardId":   cardID,
				"hostname": hostname,
				"service":  map[string]any{"kind": "port", "port": port},
			},
		},
	})
	return err
}

// Withdraw removes the tunnel exposure of this plugin.
func (c *Client) Withdraw(ctx context.Context) error {
	_, err := c.Call(ctx, "expose", map[string]any{"exposures": []any{}})
	return err
}
