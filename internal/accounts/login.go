package accounts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/core"
	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

const (
	maxInputLine  = 16 * 1024
	loginLifetime = 5 * time.Minute
)

// Timings of a sign-in session, which tests shorten.
var (
	pollInterval      = time.Second
	keepaliveInterval = 30 * time.Second
)

var errCancelled = errors.New("the sign-in was cancelled")

// Login runs one guided sign-in over a kitshn Session, with one JSON object per line (docs/user/accounts.md of
// kitshn). It answers `done` only after the core stored the account.
func Login(ctx context.Context, c Core, session *kitshn.SessionHandle, ownCard string, changed func()) {
	err := login(ctx, c, session, ownCard)
	// The answer still goes out when ctx ended with the sign-in.
	closing, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	code := 0
	if err != nil {
		code = 1
		_ = say(closing, session, map[string]any{"kind": "error", "message": err.Error()})
	} else {
		changed()
		_ = say(closing, session, map[string]any{"kind": "done"})
	}
	_ = session.SendExit(closing, code, "")
	_ = session.Close(closing, "")
}

func say(ctx context.Context, session *kitshn.SessionHandle, message map[string]any) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return session.SendStdout(ctx, append(raw, '\n'))
}

func login(ctx context.Context, c Core, session *kitshn.SessionHandle, ownCard string) error {
	if session.Op != LoginOp {
		return errors.New("this proxy opens only sign-in sessions")
	}
	target, provider, _, err := ParseTarget(ctx, c, session.Input, session.CardID, ownCard)
	if err != nil {
		return err
	}
	started, err := c.StartLogin(ctx, provider.ID, target.AccountID)
	if err != nil {
		return err
	}
	finished := false
	defer func() {
		if !finished {
			stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_ = c.CancelLogin(stop, started.State)
		}
	}()
	if !signInLink(started.URL, provider.SignIn) {
		return errors.New("the sign-in link does not open " + provider.SignIn)
	}
	lifetime := loginLifetime
	if started.ExpiresIn > 0 {
		lifetime = min(time.Duration(started.ExpiresIn)*time.Second, 30*time.Minute)
	}
	ctx, cancel := context.WithTimeoutCause(ctx, lifetime, errors.New("the sign-in took too long; start again"))
	defer cancel()
	step := map[string]any{"expiresAt": time.Now().Add(lifetime).UnixMilli()}
	if started.UserCode != "" {
		step["kind"], step["verificationUrl"], step["userCode"] = "device_code", started.URL, started.UserCode
	} else {
		step["kind"], step["authUrl"] = "pkce_redirect", started.URL
		step["hint"] = "Sign in. The last page does not load: copy its full address and paste it here."
	}
	if err := say(ctx, session, step); err != nil {
		return err
	}
	err = await(ctx, c, session, started)
	finished = err == nil
	return err
}

// await relays the pasted address to the core until the core reports the end of the sign-in.
func await(ctx context.Context, c Core, session *kitshn.SessionHandle, started core.Login) error {
	poll, keepalive := time.NewTicker(pollInterval), time.NewTicker(keepaliveInterval)
	defer poll.Stop()
	defer keepalive.Stop()
	var buffer []byte
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-session.Done():
			return errCancelled
		case <-keepalive.C:
			if err := session.SendKeepalive(ctx); err != nil {
				return errCancelled
			}
		case <-poll.C:
			done, err := c.LoginDone(ctx, started.State)
			if errors.Is(err, core.ErrUnreachable) {
				continue
			}
			if done || err != nil {
				return err
			}
		case frame := <-session.Incoming():
			if frame.Channel == kitshn.ChannelSignal {
				return errCancelled
			}
			if frame.Channel != kitshn.ChannelStdin || frame.Stream != 0 {
				continue
			}
			buffer = append(buffer, frame.Payload...)
			for {
				line, rest, found := bytes.Cut(buffer, []byte("\n"))
				if !found {
					break
				}
				buffer = rest
				var message struct{ Kind, Value string }
				if json.Unmarshal(line, &message) != nil {
					continue
				}
				if message.Kind == "cancel" {
					return errCancelled
				}
				if message.Kind != "callback" {
					continue
				}
				code, failure, ok := pastedAnswer(message.Value, started.State)
				if !ok {
					return errors.New("that address does not belong to this sign-in; start again")
				}
				if err := c.Callback(ctx, started.State, code, failure); err != nil {
					return err
				}
			}
			if len(buffer) > maxInputLine {
				return errors.New("the pasted text is too long")
			}
		}
	}
}

// pastedAnswer reads the code from the address that the provider sent the browser to, or from `code#state`, which some
// providers show instead. The address itself is never opened.
func pastedAnswer(text, state string) (code, failure string, ok bool) {
	text = strings.TrimSpace(text)
	if address, err := url.Parse(text); err == nil && address.RawQuery != "" {
		query := address.Query()
		code, failure = query.Get("code"), query.Get("error")
		return code, failure, query.Get("state") == state && (code != "" || failure != "")
	}
	code, pasted, found := strings.Cut(text, "#")
	return code, "", found && code != "" && pasted == state
}
