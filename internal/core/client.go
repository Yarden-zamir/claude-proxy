// Package core talks to the management API of the local CLIProxyAPI. That API lists, signs in and removes the accounts
// of every provider in one way, so nothing here names a provider.
package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const apiPath = "/v8/management"

// ErrUnreachable means that the core did not answer. ErrKey means that it answered and refused the management key.
// ErrOff means that it answers without its management API although the key is in its config, so it needs a restart.
var (
	ErrUnreachable = errors.New("the local CLIProxyAPI does not answer")
	ErrKey         = errors.New("the local CLIProxyAPI has a management key that this gateway does not know")
	errWrongKey    = fmt.Errorf("%w", ErrKey)
	ErrOff         = errors.New("the local CLIProxyAPI did not take its management key from its config")
)

type Client struct {
	DataDir string
	// Port returns the loopback port of the core, which a placement change can move.
	Port func() int
	HTTP *http.Client

	// refused is a key that the core did not take. The core locks this machine out after a few wrong keys, for every
	// caller, so a wrong key is not sent again until the file changes.
	mu      sync.Mutex
	refused string
}

func New(dataDir string, port func() int) *Client {
	return &Client{DataDir: dataDir, Port: port, HTTP: &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// Account is one signed-in account. It holds no token.
type Account struct {
	// ID is the name under which the core stores the account.
	ID           string    `json:"name"`
	Provider     string    `json:"provider"`
	Email        string    `json:"email"`
	Label        string    `json:"label"`
	Disabled     bool      `json:"disabled"`
	SignInNeeded bool      `json:"requires_sign_in"`
	QuotaBlocked bool      `json:"quota_blocked"`
	Unavailable  bool      `json:"unavailable"`
	RetryAfter   time.Time `json:"next_retry_after"`
	Quota        struct {
		ObservedAt time.Time         `json:"observed_at"`
		Signals    map[string]string `json:"signals"`
	} `json:"quota"`
	Cooldowns []struct {
		Model  string    `json:"model_key"`
		Until  time.Time `json:"retry_at"`
		Reason string    `json:"reason"`
	} `json:"cooldowns"`
}

// Running returns the number of model calls that the core works on now, whoever sent them.
func (c *Client) Running(ctx context.Context) (int, error) {
	var answer struct {
		Count *int `json:"in_flight"`
	}
	if err := c.call(ctx, http.MethodGet, "/observability/requests/in-flight", nil, nil, &answer); err != nil {
		return 0, err
	}
	if answer.Count == nil {
		return 0, errors.New("the local CLIProxyAPI does not count its calls")
	}
	return *answer.Count, nil
}

func (c *Client) Accounts(ctx context.Context) ([]Account, error) {
	var answer struct {
		Files []Account `json:"files"`
	}
	if err := c.call(ctx, http.MethodGet, "/credentials", nil, nil, &answer); err != nil {
		return nil, err
	}
	return answer.Files, nil
}

// Remove signs one account out: the core forgets it and deletes its local tokens.
func (c *Client) Remove(ctx context.Context, id string) error {
	return c.call(ctx, http.MethodDelete, "/credentials", url.Values{"name": {id}}, nil, nil)
}

// Login is a sign-in that waits for a person.
type Login struct {
	State string `json:"state"`
	URL   string `json:"url"`
	// UserCode is set for a device sign-in: the person types it at URL and nothing comes back through the browser.
	UserCode  string `json:"user_code"`
	ExpiresIn int    `json:"expires_in"`
}

// StartLogin opens a sign-in. With accountID, only that same account can complete it.
func (c *Client) StartLogin(ctx context.Context, provider, accountID string) (Login, error) {
	query := url.Values{"provider": {provider}}
	if accountID != "" {
		query.Set("name", accountID)
	}
	var login Login
	if err := c.call(ctx, http.MethodGet, "/oauth/auth-url", query, nil, &login); err != nil {
		return Login{}, err
	}
	if login.State == "" || login.URL == "" {
		return Login{}, errors.New("the local CLIProxyAPI returned no sign-in link")
	}
	return login, nil
}

// LoginDone reports whether the sign-in finished. An error is final.
func (c *Client) LoginDone(ctx context.Context, state string) (bool, error) {
	var answer struct{ Status, Error string }
	if err := c.call(ctx, http.MethodGet, "/oauth/status", url.Values{"state": {state}}, nil, &answer); err != nil {
		return false, err
	}
	switch answer.Status {
	case "ok":
		return true, nil
	case "wait":
		return false, nil
	default:
		return false, refusal(answer.Error)
	}
}

// Callback hands the core what the provider sent back to the browser.
func (c *Client) Callback(ctx context.Context, state, code, failure string) error {
	return c.call(ctx, http.MethodPost, "/oauth/callback", nil, map[string]string{"state": state, "code": code, "error": failure}, nil)
}

func (c *Client) CancelLogin(ctx context.Context, state string) error {
	return c.call(ctx, http.MethodDelete, "/oauth/session", url.Values{"state": {state}}, nil, nil)
}

type refusal string

func (r refusal) Error() string {
	if r == "" {
		return "the sign-in failed"
	}
	return string(r)
}

// call sends one request with the management key. On the first use, it turns the management API on.
func (c *Client) call(ctx context.Context, method, path string, query url.Values, body, into any) error {
	key, err := managementKey(c.DataDir)
	if err != nil {
		return err
	}
	c.mu.Lock()
	blocked := c.refused == key
	c.mu.Unlock()
	if blocked {
		return ErrKey
	}
	err = c.send(ctx, key, method, path, query, body, into)
	if errors.Is(err, errWrongKey) {
		c.mu.Lock()
		c.refused = key
		c.mu.Unlock()
	}
	if !errors.Is(err, ErrOff) {
		return err
	}
	if err := enableManagement(filepath.Join(c.DataDir, "config.yaml"), key); err != nil {
		return err
	}
	// The core watches its config file, so it takes the key within moments and keeps its streams. On Linux, a core
	// before 8.1.35 loses sight of a file that somebody replaced, and takes the key only at its next start.
	for range 20 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if err = c.send(ctx, key, method, path, query, body, into); !errors.Is(err, ErrOff) {
			return err
		}
	}
	return err
}

func (c *Client) send(ctx context.Context, key, method, path string, query url.Values, body, into any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	address := url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", c.Port()), Path: apiPath + path, RawQuery: query.Encode()}
	request, err := http.NewRequestWithContext(ctx, method, address.String(), reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrUnreachable
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return ErrUnreachable
	}
	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		if into == nil {
			return nil
		}
		if json.Unmarshal(raw, into) != nil {
			return errors.New("the local CLIProxyAPI returned an unreadable answer")
		}
		return nil
	case response.StatusCode == http.StatusUnauthorized:
		return errWrongKey
	case response.StatusCode == http.StatusForbidden: // Also the answer during a lockout, which says nothing about this key.
		return ErrKey
	case response.StatusCode == http.StatusNotFound && !json.Valid(raw):
		return ErrOff
	}
	var answer struct{ Error string }
	_ = json.Unmarshal(raw, &answer)
	if answer.Error == "" {
		answer.Error = fmt.Sprintf("the local CLIProxyAPI answered %d", response.StatusCode)
	}
	return refusal(strings.TrimSpace(answer.Error))
}
