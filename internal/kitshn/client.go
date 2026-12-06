// Package kitshn speaks kitshn v3 (protocol 4.0.0) directly over the daemon's
// local plugins.sock (newline-delimited JSON).
package kitshn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const Provider = "claude-proxy"
const CardKind = "claude-proxy-endpoint"

var ErrDisconnected = errors.New("Kitshn plugin socket is disconnected")

// IdentityHeaders are the Cloudflare Access headers that daemon v3 `check` verifies.
var IdentityHeaders = []string{
	"cf-access-jwt-assertion",
	"cf-access-client-id",
	"cf-access-client-secret",
	"cookie",
}

type Peer struct {
	CardID    string `json:"cardId"`
	MachineID string `json:"machineId"`
	Address   string `json:"address"`
	// Kind is optional on the wire: a Worker from before it sends no kind.
	Kind string `json:"kind"`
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
	input     io.WriteCloser
	output    io.ReadCloser
	stop      func()
	done      chan struct{}
	events    chan Event
	ops       chan Op
	writes    chan writeRequest
	closeOnce sync.Once
	sequence  atomic.Uint64
	mu        sync.Mutex
	pending   map[string]chan json.RawMessage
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
		input:   input,
		output:  output,
		stop:    stop,
		done:    make(chan struct{}),
		events:  make(chan Event, 32),
		ops:     make(chan Op, 8),
		writes:  make(chan writeRequest, 64),
		pending: make(map[string]chan json.RawMessage),
	}
	go client.read()
	go client.write()
	return client
}

func (c *Client) Done() <-chan struct{} { return c.done }
func (c *Client) Events() <-chan Event  { return c.events }

// Ops yields the `op` frames of the daemon. Each one needs exactly one Reply.
func (c *Client) Ops() <-chan Op { return c.ops }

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
	frame, err := json.Marshal(message)
	if err != nil {
		return errors.New("invalid op result")
	}
	written := make(chan error, 1)
	select {
	case c.writes <- writeRequest{ctx, append(frame, '\n'), written}:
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

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.done)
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
	warning, err := matchDaemon(status.Protocol)
	if err != nil {
		return Registration{}, err
	}

	regRaw, err := c.Call(ctx, "register", map[string]any{
		"plugin":  Provider,
		"version": Protocol,
		"ops":     append([]OpSpec{}, ops...),
	})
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

// CardID is the card ID that a peer of kitshn 2 used. Kitshn v3 generates card IDs, so a client uses
// this only when the reach list has no claude-proxy card for its preferred machine.
func CardID(machineID string) string {
	return "claude-proxy-" + machineID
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

// EndpointBody is the card body of this machine's claude-proxy card. hostname is "" when the machine does not publish.
func EndpointBody(status, hostname string) map[string]any {
	body := map[string]any{"title": "Claude proxy", "status": status}
	if hostname != "" {
		body["address"] = hostname
	}
	return body
}

func (c *Client) setData(ctx context.Context, cardID string, data map[string]any) error {
	_, err := c.Call(ctx, "call-op", map[string]any{
		"op":    "card.set_data",
		"input": map[string]any{"cardId": cardID, "data": data},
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

// EnsureCard writes body to this machine's card cardID, or creates the card when cardID is "" or kitshn
// has no such card. It returns the card ID in use, which the caller persists before it calls Expose.
// Every machine keeps one card, publishing or not: `claude-proxy.deploy` reaches a machine only through a card
// of a claude-proxy kind placed on it.
func (c *Client) EnsureCard(ctx context.Context, cardID, machineID string, body map[string]any) (string, error) {
	if cardID != "" {
		err := c.setData(ctx, cardID, body)
		if isNotFound(err) {
			cardID = "" // The owner deleted the card: create a new one.
		} else if err != nil {
			return cardID, err
		}
	}
	if cardID == "" {
		// A bare plugin call may create only a card of its own kind, in Private, on its own machine.
		raw, err := c.Call(ctx, "call-op", map[string]any{
			"op":    "card.create",
			"input": map[string]any{"kind": CardKind, "roomId": "private", "placeId": machineID, "body": body},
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
