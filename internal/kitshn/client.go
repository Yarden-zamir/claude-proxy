// Package kitshn speaks protocol 2 through the supported `kitshn provider`
// command. The CLI discovers and verifies the daemon's control socket.
package kitshn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/placement"
)

const Provider = "claude-proxy"
const Resource = "proxy"

var ErrDisconnected = errors.New("Kitshn provider is disconnected")

type Registration struct {
	Type            string   `json:"type"`
	Protocol        int      `json:"protocol"`
	ProtocolVersion *string  `json:"protocolVersion"`
	GraceMS         int64    `json:"graceMs"`
	IdentityHeaders []string `json:"identityHeaders"`
	LinkSocket      *string  `json:"linkSocket"`
	Machine         struct {
		ID string `json:"id"`
	} `json:"machine"`
	Saved struct {
		Desired map[string]placement.Parts `json:"desired"`
	} `json:"saved"`
	Problems []json.RawMessage `json:"problems"`
	// ProtocolWarning names another minor of the daemon (K-725), for one log line.
	ProtocolWarning string `json:"-"`
}

type Event struct {
	Type   string          `json:"type"`
	Kind   string          `json:"kind"`
	State  placement.Parts `json:"state"`
	Paused bool            `json:"paused"`
}

type CheckResult struct {
	Key       string            `json:"key"`
	Levels    map[string]string `json:"levels"`
	Until     int64             `json:"until"`
	Anonymous bool              `json:"anonymous"`
	Refused   json.RawMessage   `json:"refused"`
	Subject   struct {
		Type string `json:"type"`
	} `json:"subject"`
}

type writeRequest struct {
	ctx   context.Context
	frame []byte
}

type Client struct {
	input     io.WriteCloser
	output    io.ReadCloser
	stop      func()
	done      chan struct{}
	events    chan Event
	writes    chan writeRequest
	closeOnce sync.Once
	sequence  atomic.Uint64
	mu        sync.Mutex
	pending   map[string]chan json.RawMessage
	lastRead  time.Time
}

func Start(ctx context.Context, executable string) (*Client, error) {
	command := exec.Command(executable, "provider")
	input, err := command.StdinPipe()
	if err != nil {
		return nil, errors.New("cannot open Kitshn provider input")
	}
	output, err := command.StdoutPipe()
	if err != nil {
		_ = input.Close()
		return nil, errors.New("cannot open Kitshn provider output")
	}
	command.Stderr = io.Discard // Never copy daemon data into proxy request logs.
	if err := command.Start(); err != nil {
		_ = input.Close()
		_ = output.Close()
		return nil, errors.New("cannot start Kitshn provider")
	}
	client := newClient(input, output, func() {
		// This is only the child captured at spawn, never a process found by name.
		_ = command.Process.Kill()
	})
	go func() { _ = command.Wait(); client.Close() }()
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
		input: input, output: output, stop: stop, done: make(chan struct{}),
		events: make(chan Event, 32), writes: make(chan writeRequest, 64),
		pending: make(map[string]chan json.RawMessage), lastRead: time.Now(),
	}
	go client.read()
	go client.write()
	return client
}

func (c *Client) Done() <-chan struct{} { return c.done }
func (c *Client) Events() <-chan Event  { return c.events }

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

// Call correlates replies even when concurrent checks finish out of order.
// Cancellation removes the pending call without disturbing other sessions.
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
	case c.writes <- writeRequest{ctx, append(frame, '\n')}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, ErrDisconnected
	}
	select {
	case raw := <-reply:
		var answer struct {
			Type  string
			Error string
		}
		if json.Unmarshal(raw, &answer) != nil {
			return nil, errors.New("Kitshn refused the request")
		}
		if answer.Type == "error" && answer.Error != "" {
			return nil, RefusedError{answer.Error}
		}
		if answer.Type != kind {
			return nil, errors.New("Kitshn refused the request")
		}
		return raw, nil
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
			if request.ctx.Err() != nil {
				continue
			}
			if _, err := io.Copy(c.input, bytes.NewReader(request.frame)); err != nil {
				c.Close()
				return
			}
		}
	}
}

func (c *Client) read() {
	defer c.Close()
	scanner := bufio.NewScanner(c.output)
	// Matches Kitshn's protocol-2 line limit; unknown fields/events are additive.
	scanner.Buffer(make([]byte, 4096), 17*1024*1024+1)
	for scanner.Scan() {
		c.mu.Lock()
		c.lastRead = time.Now()
		c.mu.Unlock()
		var message struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if json.Unmarshal(scanner.Bytes(), &message) != nil {
			return
		}
		if message.ID != "" {
			c.mu.Lock()
			reply := c.pending[message.ID]
			delete(c.pending, message.ID)
			c.mu.Unlock()
			if reply != nil {
				reply <- append(json.RawMessage(nil), scanner.Bytes()...)
			}
			continue
		}
		if message.Type == "ping" {
			select {
			case c.writes <- writeRequest{context.Background(), []byte("{\"type\":\"pong\"}\n")}:
			case <-c.done:
				return
			default:
				return // Never deadlock the reader behind a stalled daemon.
			}
			continue
		}
		switch message.Type {
		case "desired", "grants-changed", "sync", "reach":
			var event Event
			if json.Unmarshal(scanner.Bytes(), &event) != nil {
				return
			}
			select {
			case c.events <- event:
			case <-c.done:
				return
			default:
				return // Losing a revocation must disconnect, never silently drop it.
			}
		}
	}
}

func (c *Client) Register(ctx context.Context, instance string) (Registration, error) {
	raw, err := c.Call(ctx, "register", map[string]any{
		"protocol": 2, "protocolVersion": Protocol, "provider": Provider, "instance": instance,
		"kinds": []any{
			map[string]any{"id": "claude-proxy.endpoint", "name": "Claude proxy", "levels": map[string]string{"view": "use"}},
			map[string]any{"id": placement.Kind, "name": "Proxy placement", "levels": map[string]string{}, "state": map[string]any{"schema": placement.Schema}},
		},
		"commands": []any{}, "resources": []any{},
	})
	if err != nil {
		return Registration{}, err
	}
	var answer Registration
	if json.Unmarshal(raw, &answer) != nil || answer.Protocol != 2 || answer.Machine.ID == "" || answer.GraceMS <= 0 || len(answer.Problems) != 0 {
		return Registration{}, errors.New("Kitshn did not accept the proxy provider")
	}
	daemonProtocol := legacyDaemonProtocol
	if answer.ProtocolVersion != nil {
		daemonProtocol = *answer.ProtocolVersion
	}
	// K-725: the running daemon's answer decides, not the kitshn binary on disk.
	if answer.ProtocolWarning, err = matchDaemon(daemonProtocol); err != nil {
		return Registration{}, err
	}
	go c.watchdog(time.Duration(answer.GraceMS) * time.Millisecond)
	return answer, nil
}

// K-704: a silent, still-open pipe is a disconnect too. Revocations and
// pending authorization must not wait forever behind a stalled daemon.
func (c *Client) watchdog(grace time.Duration) {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-timer.C:
			c.mu.Lock()
			remaining := time.Until(c.lastRead.Add(grace))
			c.mu.Unlock()
			if remaining <= 0 {
				c.Close()
				return
			}
			timer.Reset(remaining)
		}
	}
}

func (c *Client) Check(ctx context.Context, headers map[string]string) (CheckResult, error) {
	encoded, err := json.Marshal(headers)
	if err != nil {
		return CheckResult{}, errors.New("invalid identity headers")
	}
	hash := sha256.Sum256(encoded)
	key := hex.EncodeToString(hash[:])
	raw, err := c.Call(ctx, "check", map[string]any{"requests": []any{map[string]any{"key": key, "headers": headers}}})
	if err != nil {
		return CheckResult{}, err
	}
	var answer struct {
		Results []CheckResult `json:"results"`
	}
	if json.Unmarshal(raw, &answer) != nil || len(answer.Results) != 1 || answer.Results[0].Key != key {
		return CheckResult{}, errors.New("Kitshn did not return the identity check")
	}
	return answer.Results[0], nil
}

// InitMachine uses a distinct message type so an older daemon or Worker can
// never mistake conditional initialization for an unconditional state change.
func (c *Client) InitMachine(ctx context.Context, value json.RawMessage) (bool, error) {
	raw, err := c.Call(ctx, "desired-init", map[string]any{
		"provider": Provider, "kind": placement.Kind, "part": "machine", "value": value,
	})
	if err != nil {
		return false, err
	}
	var answer struct {
		Initialized *bool `json:"initialized"`
	}
	if json.Unmarshal(raw, &answer) != nil || answer.Initialized == nil {
		return false, errors.New("Kitshn did not confirm conditional initialization")
	}
	return *answer.Initialized, nil
}

func (c *Client) Publish(ctx context.Context, port int) error {
	raw, err := c.Call(ctx, "upsert", map[string]any{"provider": Provider, "resources": []any{
		map[string]any{"id": Resource, "kind": "claude-proxy.endpoint", "name": "Claude proxy", "status": "running", "site": map[string]int{"port": port}},
	}})
	if err != nil {
		return err
	}
	var answer struct{ Problems []json.RawMessage }
	if json.Unmarshal(raw, &answer) != nil || len(answer.Problems) != 0 {
		return errors.New("Kitshn did not accept the proxy resource")
	}
	return nil
}

func (c *Client) Withdraw(ctx context.Context) error {
	_, err := c.Call(ctx, "remove", map[string]any{"provider": Provider, "ids": []string{Resource}})
	return err
}
