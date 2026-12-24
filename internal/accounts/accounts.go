// Package accounts shows, signs in and signs out the accounts of the local CLIProxyAPI for the kitshn card. A slot of
// the card is one provider of recipe.json and holds any number of accounts. Tokens never leave this machine.
package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	recipe "github.com/Yarden-zamir/claude-proxy"
	"github.com/Yarden-zamir/claude-proxy/internal/core"
	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

const (
	ListOp   = "claude-proxy.accounts"
	LoginOp  = "claude-proxy.login"
	LogoutOp = "claude-proxy.logout"
)

// Core is the part of core.Client that this package needs.
type Core interface {
	Accounts(context.Context) ([]core.Account, error)
	Remove(context.Context, string) error
	StartLogin(ctx context.Context, provider, accountID string) (core.Login, error)
	LoginDone(ctx context.Context, state string) (bool, error)
	Callback(ctx context.Context, state, code, failure string) error
	CancelLogin(ctx context.Context, state string) error
}

// SignInOrigins are the https origins that a guided sign-in may open.
func SignInOrigins() []string {
	var origins []string
	for _, provider := range recipe.Providers() {
		if !slices.Contains(origins, provider.SignIn) {
			origins = append(origins, provider.SignIn)
		}
	}
	return origins
}

type State string

const (
	Ready State = "ready"
	// Limited: the provider refuses more work until Until.
	Limited State = "limited"
	SignIn  State = "sign_in"
	// Failing: the core does not use the account, for another reason than a limit.
	Failing State = "failing"
	Off     State = "off"
)

// Account is what the map shows of one account.
type Account struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State State  `json:"state"`
	// Until is when a limited account works again, in Unix milliseconds.
	Until int64 `json:"until,omitempty"`
	// Models are at their limit while the account still serves others.
	Models []Model `json:"models,omitempty"`
	// Limits is the usage that the provider reported with the last answer to this account, at SeenAt. The provider
	// counts the use of every machine, so two machines with the same account see the same limits.
	Limits []Usage `json:"limits,omitempty"`
	SeenAt int64   `json:"seenAt,omitempty"`
}

type Model struct {
	Name  string `json:"name"`
	Until int64  `json:"until"`
}

type Usage struct {
	Label string `json:"label"`
	// Percent of the limit in use, 0 to 100.
	Percent  int   `json:"percent"`
	ResetsAt int64 `json:"resetsAt,omitempty"`
}

type Provider struct {
	ID       string    `json:"id"`
	Label    string    `json:"label"`
	Accounts []Account `json:"accounts"`
}

// List groups the accounts of the core by provider, in the order of the recipe. A provider without accounts stays in
// the list, so the map can offer to add one.
func List(ctx context.Context, c Core, now time.Time) ([]Provider, error) {
	stored, err := c.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	var list []Provider
	for _, provider := range recipe.Providers() {
		group := Provider{ID: provider.ID, Label: provider.Label, Accounts: []Account{}}
		for _, account := range stored {
			if account.Provider == provider.ID {
				group.Accounts = append(group.Accounts, describe(provider, account, now))
			}
		}
		list = append(list, group)
	}
	return list, nil
}

func describe(provider recipe.Provider, stored core.Account, now time.Time) Account {
	account := Account{ID: stored.ID, Name: stored.Email, State: Ready}
	if account.Name == "" {
		account.Name = stored.Label
	}
	if account.Name == "" {
		account.Name = stored.ID
	}
	switch {
	case stored.Disabled:
		account.State = Off
	case stored.SignInNeeded:
		account.State = SignIn
	case stored.Unavailable && !stored.QuotaBlocked:
		account.State = Failing
	case stored.Unavailable:
		account.State = Limited
		if stored.RetryAfter.After(now) {
			account.Until = stored.RetryAfter.UnixMilli()
		}
	}
	if account.State == Ready {
		for _, cooldown := range stored.Cooldowns {
			if cooldown.Model != "" && strings.Contains(cooldown.Reason, "quota") && cooldown.Until.After(now) {
				account.Models = append(account.Models, Model{Name: cooldown.Model, Until: cooldown.Until.UnixMilli()})
			}
		}
	}
	for _, limit := range provider.Limits {
		used, err := strconv.ParseFloat(stored.Quota.Signals[limit.Used], 64)
		if err != nil || math.IsNaN(used) || math.IsInf(used, 0) {
			continue
		}
		usage := Usage{Label: limit.Label, Percent: int(math.Round(min(max(used/limit.Full, 0), 1) * 100))}
		if resets, ok := parseTime(stored.Quota.Signals[limit.Resets]); ok {
			if !resets.After(now) {
				usage.Percent = 0 // The window ended after the provider reported it.
			} else {
				usage.ResetsAt = resets.UnixMilli()
			}
		}
		account.Limits = append(account.Limits, usage)
	}
	if len(account.Limits) > 0 && !stored.Quota.ObservedAt.IsZero() {
		account.SeenAt = stored.Quota.ObservedAt.UnixMilli()
	}
	return account
}

func parseTime(text string) (time.Time, bool) {
	if seconds, err := strconv.ParseInt(text, 10, 64); err == nil && seconds > 0 {
		return time.Unix(seconds, 0), true
	}
	at, err := time.Parse(time.RFC3339, text)
	return at, err == nil
}

// Target names what a sign-in or sign-out acts on. Without AccountID, a sign-in adds an account, and a sign-out takes the
// only account of the slot.
type Target struct {
	CardID    string `json:"cardId"`
	SlotID    string `json:"slotId"`
	AccountID string `json:"accountId"`
}

// ParseTarget refuses an input for another card, an unknown provider or an account of another provider.
func ParseTarget(ctx context.Context, c Core, raw json.RawMessage, cardID *string, ownCard string) (Target, recipe.Provider, []core.Account, error) {
	var target Target
	fail := func(text string) (Target, recipe.Provider, []core.Account, error) {
		return Target{}, recipe.Provider{}, nil, errors.New(text)
	}
	if json.Unmarshal(raw, &target) != nil {
		return fail("the input must be a JSON object with cardId and slotId")
	}
	if ownCard == "" || cardID == nil || *cardID != ownCard || target.CardID != ownCard {
		return fail("this op reaches only this machine's proxy card")
	}
	provider, known := recipe.FindProvider(target.SlotID)
	if !known {
		return fail(fmt.Sprintf("this proxy has no provider %q", target.SlotID))
	}
	stored, err := c.Accounts(ctx)
	if err != nil {
		return Target{}, recipe.Provider{}, nil, err
	}
	stored = slices.DeleteFunc(stored, func(account core.Account) bool {
		return account.Provider != provider.ID || (target.AccountID != "" && account.ID != target.AccountID)
	})
	if target.AccountID != "" && len(stored) == 0 {
		return fail(fmt.Sprintf("%s has no such account on this machine", provider.Label))
	}
	return target, provider, stored, nil
}

// Logout removes one account.
func Logout(ctx context.Context, c Core, raw json.RawMessage, cardID *string, ownCard string) (map[string]any, error) {
	target, provider, stored, err := ParseTarget(ctx, c, raw, cardID, ownCard)
	if err != nil {
		return nil, err
	}
	if target.AccountID == "" && len(stored) > 1 {
		return nil, fmt.Errorf("%s has %d accounts here, so name the one to sign out in accountId", provider.Label, len(stored))
	}
	for i, account := range stored {
		if err := c.Remove(ctx, account.ID); err != nil {
			return nil, fmt.Errorf("signed out %d of %d accounts: %w", i, len(stored), err)
		}
	}
	return map[string]any{"slotId": target.SlotID, "removed": len(stored)}, nil
}

const (
	IssueNoAccounts = "claude-proxy.pool_empty" // For a card that has no accounts capability yet.
	IssueLimited    = "claude-proxy.limit_reached"
	IssueCore       = "claude-proxy.core_unreachable"
	IssueUpdate     = "claude-proxy.core_outdated"
	IssueSettings   = "claude-proxy.settings_refused"
)

var IssueKinds = []kitshn.IssueDecl{
	{Kind: IssueNoAccounts, Label: "The proxy has no account that works", DefaultSeverity: "critical"},
	{Kind: IssueLimited, Label: "Every account of a provider is at its limit", DefaultSeverity: "warning"},
	{Kind: IssueCore, Label: "The proxy cannot read its accounts", DefaultSeverity: "warning"},
	{Kind: IssueSettings, Label: "The proxy cannot use its settings", DefaultSeverity: "critical"},
	{Kind: IssueUpdate, Label: "The proxy could not update CLIProxyAPI", DefaultSeverity: "warning"},
}

// Issues turns the accounts into Health issues. kitshn stores them, so they name no email address.
func Issues(list []Provider, failure error, now time.Time) []kitshn.CardIssue {
	if failure != nil {
		return []kitshn.CardIssue{{Kind: IssueCore, Severity: "warning", Detail: failure.Error()}}
	}
	var issues []kitshn.CardIssue
	usable := 0
	for _, provider := range list {
		count, until := map[State]int{}, int64(0)
		for _, account := range provider.Accounts {
			count[account.State]++
			if account.State == Limited && account.Until > 0 && (until == 0 || account.Until < until) {
				until = account.Until
			}
		}
		usable += count[Ready] + count[Limited]
		total := len(provider.Accounts) - count[Off]
		switch {
		case total == 0:
			continue
		case count[SignIn] == total:
			issues = append(issues, kitshn.CardIssue{Kind: "accounts.logged_out", Severity: "critical", SlotID: provider.ID,
				Detail: fmt.Sprintf("%s: every account needs a new sign-in", provider.Label)})
			continue
		case count[SignIn] > 0:
			issues = append(issues, kitshn.CardIssue{Kind: "accounts.error", Severity: "warning", SlotID: provider.ID,
				Detail: fmt.Sprintf("%s: %d of %d accounts need a new sign-in", provider.Label, count[SignIn], total)})
		case count[Failing] > 0:
			issues = append(issues, kitshn.CardIssue{Kind: "accounts.error", Severity: "warning", SlotID: provider.ID,
				Detail: fmt.Sprintf("%s: %d of %d accounts do not work now", provider.Label, count[Failing], total)})
		}
		if count[Ready] == 0 && count[Limited] > 0 {
			detail := fmt.Sprintf("%s: every working account is at its limit", provider.Label)
			if until > 0 {
				detail += " until " + time.UnixMilli(until).In(now.Location()).Format("Mon 2 Jan 15:04 MST")
			}
			issues = append(issues, kitshn.CardIssue{Kind: IssueLimited, Severity: "warning", SlotID: provider.ID, Detail: detail})
		}
	}
	if usable == 0 && len(issues) == 0 {
		// With no slot, the issue covers every slot of the card, so none of them reads as ready.
		issues = append(issues, kitshn.CardIssue{Kind: "accounts.logged_out", Severity: "critical", Detail: "Nobody is signed in on this machine"})
	}
	return issues
}

// Stamp gives each issue the time it began, which it keeps while it lasts.
func Stamp(issues, previous []kitshn.CardIssue, now time.Time) []kitshn.CardIssue {
	stamped := make([]kitshn.CardIssue, 0, len(issues))
	for _, issue := range issues {
		issue.Since, issue.Detail = now.UnixMilli(), kitshn.SanitizeIssueDetail(issue.Detail)
		for _, old := range previous {
			if old.Kind == issue.Kind && old.SlotID == issue.SlotID {
				issue.Since = old.Since
			}
		}
		stamped = append(stamped, issue)
	}
	return stamped
}

// signInLink returns link when it opens the sign-in origin of provider, and nothing else.
func signInLink(link, origin string) bool {
	rest, found := strings.CutPrefix(link, origin)
	return found && (rest == "" || rest[0] == '/' || rest[0] == '?') && !strings.ContainsAny(link, " \t\r\n\x00\\")
}

// WithoutSlots is the list for a card that has no accounts capability: kitshn takes only this plugin's own kinds there.
func WithoutSlots(issues []kitshn.CardIssue) []kitshn.CardIssue {
	own := []kitshn.CardIssue{}
	for _, issue := range issues {
		if issue.Kind == "accounts.logged_out" {
			issue.Kind = IssueNoAccounts
		}
		issue.SlotID = ""
		repeated := slices.ContainsFunc(own, func(other kitshn.CardIssue) bool { return other.Kind == issue.Kind })
		if strings.HasPrefix(issue.Kind, kitshn.Provider+".") && !repeated {
			own = append(own, issue)
		}
	}
	return own
}
