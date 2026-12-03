package kitshn

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrAccessDenied = errors.New("Kitshn did not grant proxy access")
	errStaleCheck   = errors.New("Kitshn grants changed during the check")
)

const grantTTL = 5 * time.Minute

// Access delegates visitor verification to daemon v3 `check`. An identity header
// authorizes the publishing endpoint only after a fresh check grants access on cardID.
type Access struct {
	mu      sync.Mutex
	client  *Client
	cardID  string
	headers []string
	version uint64
	epoch   uint64
	changed chan struct{}
}

type Grant struct {
	Until   time.Time
	version uint64
	epoch   uint64
	headers map[string]string
}

func (g Grant) StripIdentity(headers http.Header) {
	for name := range g.headers {
		headers.Del(name)
	}
}

type accessSnapshot struct {
	client  *Client
	cardID  string
	headers []string
	version uint64
	epoch   uint64
	changed <-chan struct{}
}

func NewAccess() *Access { return &Access{changed: make(chan struct{})} }

func (a *Access) Connect(client *Client, cardID string, headers []string) error {
	if client == nil || cardID == "" || len(headers) == 0 || len(headers) > 16 {
		return errors.New("Kitshn did not advertise card or identity headers")
	}
	for _, name := range headers {
		if len(name) == 0 || len(name) > 128 || strings.IndexFunc(name, func(c rune) bool {
			return c > 127 || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~", c)
		}) >= 0 {
			return errors.New("Kitshn advertised invalid identity headers")
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.client = client
	a.cardID = cardID
	a.headers = append([]string(nil), headers...)
	a.epoch++
	a.signal()
	return nil
}

func (a *Access) Disconnect(client *Client) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client == client {
		a.client = nil
		a.cardID = ""
		a.epoch++
		a.signal()
	}
}

func (a *Access) Changed(client *Client) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client == client {
		a.signal()
	}
}

// signal is called only with mu held. Replacing the channel avoids a gap
// between the initial check and a stream starting to watch for revocation.
func (a *Access) signal() {
	a.version++
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *Access) snapshot() accessSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return accessSnapshot{a.client, a.cardID, a.headers, a.version, a.epoch, a.changed}
}

func (a *Access) Authorize(ctx context.Context, raw http.Header) (Grant, error) {
	snapshot := a.snapshot()
	if snapshot.client == nil {
		return Grant{}, ErrDisconnected
	}
	headers := make(map[string]string)
	for _, name := range snapshot.headers {
		values := raw.Values(name)
		if len(values) > 1 || (len(values) == 1 && len(values[0]) > 8192) {
			return Grant{}, ErrAccessDenied
		}
		if len(values) == 1 && values[0] != "" {
			headers[strings.ToLower(name)] = values[0]
		}
	}
	if len(headers) == 0 {
		return Grant{}, ErrAccessDenied
	}
	return a.checkCurrent(ctx, snapshot, headers)
}

func (a *Access) checkCurrent(ctx context.Context, snapshot accessSnapshot, headers map[string]string) (Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	epoch := snapshot.epoch
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return Grant{}, err
		}
		if snapshot.epoch != epoch {
			return Grant{}, ErrAccessDenied
		}
		grant, err := a.check(ctx, snapshot, headers)
		if contextErr := ctx.Err(); contextErr != nil {
			return Grant{}, contextErr
		}
		if !errors.Is(err, errStaleCheck) {
			return grant, err
		}
		snapshot = a.snapshot()
	}
	return Grant{}, ErrAccessDenied
}

func (a *Access) check(ctx context.Context, snapshot accessSnapshot, headers map[string]string) (Grant, error) {
	if snapshot.client == nil {
		return Grant{}, ErrDisconnected
	}
	checkContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, err := snapshot.client.Check(checkContext, snapshot.cardID, headers)
	if err != nil {
		return Grant{}, err
	}
	current := a.snapshot()
	if current.epoch != snapshot.epoch {
		return Grant{}, ErrAccessDenied
	}
	if current.version != snapshot.version {
		return Grant{}, errStaleCheck
	}
	if !result.Allowed || result.Visitor == nil ||
		(result.Visitor.Verifier != "place" && result.Visitor.Verifier != "person" && result.Visitor.Verifier != "token") {
		return Grant{}, ErrAccessDenied
	}
	return Grant{time.Now().Add(grantTTL), snapshot.version, snapshot.epoch, headers}, nil
}

// Watch ends an active response on expiry, lost grants, or any disconnect. A
// reconnect never resumes a response authorized by the earlier connection.
func (a *Access) Watch(ctx context.Context, grant Grant, lost context.CancelFunc) {
	for {
		snapshot := a.snapshot()
		if snapshot.client == nil || snapshot.epoch != grant.epoch {
			lost()
			return
		}
		if snapshot.version != grant.version {
			checkContext, cancel := context.WithDeadline(ctx, grant.Until)
			latest, err := a.checkCurrent(checkContext, snapshot, grant.headers)
			cancel()
			if err != nil {
				lost()
				return
			}
			grant = latest
			continue
		}
		timer := time.NewTimer(time.Until(grant.Until))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-snapshot.changed:
			timer.Stop()
		case <-snapshot.client.Done():
			timer.Stop()
			lost()
			return
		case <-timer.C:
			lost()
			return
		}
	}
}
