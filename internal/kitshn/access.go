package kitshn

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

var (
	ErrAccessDenied = errors.New("Kitshn did not grant proxy access")
	errStaleCheck   = errors.New("Kitshn grants changed during the check")
)

const (
	grantTTL = 5 * time.Minute
	// AttestHeader carries a kitshn audience-bound attestation (`aud: accounts:<cardId>`).
	AttestHeader = "X-Kitshn-Attest"
	// AccountSlotHeader optionally names which configured account slot an attested caller wants to spend.
	AccountSlotHeader = "X-Kitshn-Account-Slot"
	// DefaultAccountSlot is the default slot checked when an attested caller omits AccountSlotHeader.
	DefaultAccountSlot = "claude"
	maxAttestBytes     = 16 * 1024
)

// ValidAccountSlotID matches kitshn's ACCOUNT_SLOT_ID pattern `^[a-z][a-z0-9_]{0,39}$`.
func ValidAccountSlotID(slotID string) bool {
	if len(slotID) < 1 || len(slotID) > 40 {
		return false
	}
	for i := 0; i < len(slotID); i++ {
		c := slotID[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower {
			return false
		}
		if !isLower && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

// Access asks the daemon whether an attested local caller may use the accounts of cardID.
type Access struct {
	mu      sync.Mutex
	client  *Client
	cardID  string
	version uint64
	epoch   uint64
	changed chan struct{}
}

type Grant struct {
	Until   time.Time
	version uint64
	epoch   uint64
	attest  string
	slotID  string
}

type accessSnapshot struct {
	client  *Client
	cardID  string
	version uint64
	epoch   uint64
	changed <-chan struct{}
}

func NewAccess() *Access { return &Access{changed: make(chan struct{})} }

func (a *Access) Connect(client *Client, cardID string) error {
	if client == nil || cardID == "" {
		return errors.New("access checks need a kitshn connection and a card")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.client = client
	a.cardID = cardID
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
	return accessSnapshot{a.client, a.cardID, a.version, a.epoch, a.changed}
}

func (a *Access) checkCurrent(ctx context.Context, snapshot accessSnapshot, request Grant) (Grant, error) {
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
		grant, err := a.check(ctx, snapshot, request)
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

func (a *Access) check(ctx context.Context, snapshot accessSnapshot, request Grant) (Grant, error) {
	if snapshot.client == nil {
		return Grant{}, ErrDisconnected
	}
	checkContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var result CheckResult
	var err error
	result, err = snapshot.client.CheckAccountUse(checkContext, snapshot.cardID, request.slotID, request.attest)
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
	if !result.Allowed || result.Visitor == nil || result.Visitor.Verifier != "place" {
		return Grant{}, ErrAccessDenied
	}
	request.Until = time.Now().Add(grantTTL)
	request.version, request.epoch = snapshot.version, snapshot.epoch
	return request, nil
}

// AuthorizeAttested verifies an audience-bound kitshn attestation (`X-Kitshn-Attest`) against the daemon's local
// leased `accounts.use.claude` grant. Because this gateway forwards Anthropic routes to the machine's local Claude
// pool and cannot pin spend to a named or non-Claude account, any `X-Kitshn-Account-Slot` other than `claude` is
// refused. Returns `(grant, true, nil)` when attested and allowed, `(zero, false, nil)` when `X-Kitshn-Attest` is
// absent, and `(zero, true, err)` when present but invalid or refused.
func (a *Access) AuthorizeAttested(ctx context.Context, raw http.Header) (Grant, bool, error) {
	values := raw.Values(AttestHeader)
	if len(values) == 0 {
		return Grant{}, false, nil
	}
	if len(values) > 1 || values[0] == "" || len(values[0]) > maxAttestBytes {
		return Grant{}, true, ErrAccessDenied
	}
	attest := values[0]
	slotID := DefaultAccountSlot
	slotValues := raw.Values(AccountSlotHeader)
	if len(slotValues) > 1 {
		return Grant{}, true, ErrAccessDenied
	}
	if len(slotValues) == 1 {
		if !ValidAccountSlotID(slotValues[0]) || slotValues[0] != DefaultAccountSlot {
			return Grant{}, true, ErrAccessDenied
		}
		slotID = slotValues[0]
	}
	grant, err := a.checkCurrent(ctx, a.snapshot(), Grant{slotID: slotID, attest: attest})
	return grant, true, err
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
			latest, err := a.checkCurrent(checkContext, snapshot, grant)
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
