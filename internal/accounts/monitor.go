package accounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

const (
	// DefaultExpiringThreshold triggers `accounts.expiring` well inside CLIProxyAPI's 4h RefreshLead,
	// indicating that automatic background token refresh has failed to renew the access token.
	DefaultExpiringThreshold = 1 * time.Hour
	// DefaultExpiredGrace delays escalating a newly expired access token to critical `accounts.logged_out`,
	// giving CLIProxyAPI time to refresh after sleep or a brief offline period without paging immediately.
	DefaultExpiredGrace = 10 * time.Minute
	// DefaultStaleThreshold triggers `accounts.stale` when no token refresh has occurred for 30 days.
	DefaultStaleThreshold = 30 * 24 * time.Hour

	maxAuthFileBytes = 256 * 1024
)

// AuthFileStatus holds strictly non-secret metadata parsed from one CLIProxyAPI auth JSON file.
type AuthFileStatus struct {
	FileName    string
	Provider    string
	Disabled    bool
	ExpiredAt   *time.Time
	LastRefresh *time.Time
}

// ScanAuthDir inspects regular `*.json` auth files inside authDir and returns only health metadata.
// Returns parsed statuses plus the number of unreadable/corrupt `.json` files.
func ScanAuthDir(authDir string) ([]AuthFileStatus, int, error) {
	info, err := os.Lstat(authDir)
	if err == nil && !info.IsDir() {
		return nil, 0, errors.New("auth directory must be a real directory")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	entries, err := os.ReadDir(authDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var (
		statuses []AuthFileStatus
		corrupt  int
	)
	for _, entry := range entries {
		name := entry.Name()
		if !validAuthFileName(name) {
			continue
		}
		full := filepath.Join(authDir, name)
		info, err := os.Lstat(full)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxAuthFileBytes {
			corrupt++
			continue
		}
		status, outcome := parseAuthMetadata(full, name)
		switch outcome {
		case authParsed:
			statuses = append(statuses, status)
		case authCorrupt:
			corrupt++
		}
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].FileName < statuses[j].FileName })
	return statuses, corrupt, nil
}

type authParseOutcome int

const (
	authParsed authParseOutcome = iota
	authIgnored
	authCorrupt
)

func parseAuthMetadata(path, name string) (AuthFileStatus, authParseOutcome) {
	f, err := os.Open(path)
	if err != nil {
		return AuthFileStatus{}, authCorrupt
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxAuthFileBytes+1))
	if err != nil || len(data) > maxAuthFileBytes {
		return AuthFileStatus{}, authCorrupt
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return AuthFileStatus{}, authCorrupt
	}
	provider := ""
	for _, key := range []string{"type", "provider"} {
		if v, ok := raw[key]; ok {
			var s string
			if json.Unmarshal(v, &s) != nil {
				return AuthFileStatus{}, authCorrupt
			}
			if s != "" {
				provider = NormalizeProvider(s)
				if provider == "" {
					return AuthFileStatus{}, authIgnored
				}
				break
			}
		}
	}
	if provider == "" {
		// Infer provider from CLIProxyAPI's standard filename prefix if metadata omitted `type`.
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "claude-") {
			provider = ProviderClaude
		} else if strings.HasPrefix(lower, "codex-") {
			provider = ProviderCodex
		}
	}
	if provider == "" {
		// Ignore valid JSON files for other CLIProxyAPI providers (e.g. antigravity, gemini).
		return AuthFileStatus{}, authIgnored
	}
	var disabled bool
	if v, ok := raw["disabled"]; ok {
		if json.Unmarshal(v, &disabled) != nil {
			return AuthFileStatus{}, authCorrupt
		}
	}
	var expiredAt *time.Time
	for _, key := range []string{"expired", "expires_at", "expiresAt"} {
		if v, ok := raw[key]; ok {
			if ts, ok := parseTimestamp(v); ok {
				expiredAt = &ts
				break
			}
		}
	}
	var lastRefresh *time.Time
	for _, key := range []string{"last_refresh", "lastRefresh"} {
		if v, ok := raw[key]; ok {
			if ts, ok := parseTimestamp(v); ok {
				lastRefresh = &ts
				break
			}
		}
	}
	return AuthFileStatus{
		FileName:    name,
		Provider:    provider,
		Disabled:    disabled,
		ExpiredAt:   expiredAt,
		LastRefresh: lastRefresh,
	}, authParsed
}

func parseTimestamp(raw json.RawMessage) (time.Time, bool) {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		text = strings.TrimSpace(text)
		if text == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if ts, err := time.Parse(layout, text); err == nil {
				return ts, true
			}
		}
		if n, err := strconv.ParseInt(text, 10, 64); err == nil && n > 0 {
			return unixTime(n), true
		}
		return time.Time{}, false
	}
	var num int64
	if json.Unmarshal(raw, &num) == nil && num > 0 {
		return unixTime(num), true
	}
	return time.Time{}, false
}

func unixTime(n int64) time.Time {
	// Distinguish milliseconds (>= 1e12) from seconds.
	if n >= 1_000_000_000_000 {
		return time.UnixMilli(n)
	}
	return time.Unix(n, 0)
}

// Monitor evaluates local auth-dir health into kitshn `card-issue` lists while keeping `since` timestamps stable.
type Monitor struct {
	mu                sync.Mutex
	since             map[string]int64
	expiredSeen       map[string]time.Time
	Now               func() time.Time
	ExpiringThreshold time.Duration
	ExpiredGrace      time.Duration
	StaleThreshold    time.Duration
}

func NewMonitor() *Monitor {
	return &Monitor{
		since:             map[string]int64{},
		expiredSeen:       map[string]time.Time{},
		Now:               time.Now,
		ExpiringThreshold: DefaultExpiringThreshold,
		ExpiredGrace:      DefaultExpiredGrace,
		StaleThreshold:    DefaultStaleThreshold,
	}
}

// Evaluation holds both the full `accounts.*` + plugin issue list (for cards with `accounts` capability)
// and the plugin-only fallback list (for cards that do not yet hold the `accounts` capability).
type Evaluation struct {
	WithAccounts []kitshn.CardIssue
	PluginOnly   []kitshn.CardIssue
}

// Evaluate scans authDir and computes the current active issues.
func (m *Monitor) Evaluate(authDir string, bindings map[string]SlotBinding, coreHealthy bool) Evaluation {
	nowTime := time.Now()
	if m.Now != nil {
		nowTime = m.Now()
	}
	nowMs := nowTime.UnixMilli()
	expiringWindow := m.ExpiringThreshold
	if expiringWindow <= 0 {
		expiringWindow = DefaultExpiringThreshold
	}
	expiredGrace := m.ExpiredGrace
	if expiredGrace <= 0 {
		expiredGrace = DefaultExpiredGrace
	}
	staleWindow := m.StaleThreshold
	if staleWindow <= 0 {
		staleWindow = DefaultStaleThreshold
	}

	statuses, corrupt, scanErr := ScanAuthDir(authDir)
	byFile := make(map[string]AuthFileStatus, len(statuses))
	byProvider := map[string][]AuthFileStatus{}
	bound := boundFiles(bindings)
	for _, st := range statuses {
		byFile[st.FileName] = st
		if bound[st.FileName] {
			continue
		}
		byProvider[st.Provider] = append(byProvider[st.Provider], st)
	}

	// Track when each expired (file, expiry) pair was first observed so wake-from-sleep after an hours-long
	// outage still gets the full ExpiredGrace window for CLIProxyAPI's refresher before paging critical.
	m.mu.Lock()
	if m.expiredSeen == nil {
		m.expiredSeen = map[string]time.Time{}
	}
	activeExpired := map[string]bool{}
	firstExpiredSeen := map[string]time.Time{}
	if scanErr == nil {
		for _, st := range statuses {
			if st.Disabled || st.ExpiredAt == nil || st.ExpiredAt.After(nowTime) {
				continue
			}
			key := expiredKey(st.FileName, *st.ExpiredAt)
			activeExpired[key] = true
			seen, ok := m.expiredSeen[key]
			if !ok {
				seen = nowTime
				m.expiredSeen[key] = seen
			}
			firstExpiredSeen[key] = seen
		}
		for key := range m.expiredSeen {
			if !activeExpired[key] {
				delete(m.expiredSeen, key)
			}
		}
	}
	m.mu.Unlock()

	slots := []string{ProviderClaude}
	if len(byProvider[ProviderCodex]) > 0 {
		slots = append(slots, ProviderCodex)
	}
	for slotID := range bindings {
		if !slices.Contains(slots, slotID) {
			slots = append(slots, slotID)
		}
	}
	sort.Strings(slots)

	var (
		withAccounts []kitshn.CardIssue
		pluginOnly   []kitshn.CardIssue
		claudeReady  bool
	)

	if scanErr != nil {
		withAccounts = append(withAccounts, kitshn.CardIssue{
			Kind:     "accounts.error",
			Severity: "warning",
			Detail:   "Local auth directory could not be read",
		})
	} else {
		for _, slotID := range slots {
			provider, ok := ProviderForSlot(slotID, bindings)
			if !ok {
				continue
			}
			var slotFiles []AuthFileStatus
			missingBound := 0
			if binding := bindings[slotID]; !IsPoolSlot(slotID) {
				for _, name := range binding.Files {
					if st, found := byFile[name]; found && st.Provider == provider {
						slotFiles = append(slotFiles, st)
					} else {
						missingBound++
					}
				}
			} else {
				slotFiles = byProvider[provider]
			}
			slotIssues, slotAvailable := evaluateSlot(slotID, provider, slotFiles, missingBound, nowTime, expiringWindow, expiredGrace, staleWindow, firstExpiredSeen)
			withAccounts = append(withAccounts, slotIssues...)
			if slotID == ProviderClaude && slotAvailable {
				claudeReady = true
			}
		}
		if corrupt > 0 {
			withAccounts = append(withAccounts, kitshn.CardIssue{
				Kind:     "accounts.error",
				Severity: "warning",
				Detail:   fmt.Sprintf("%d auth file(s) in local auth directory could not be parsed", corrupt),
			})
		}
	}

	if !claudeReady {
		pluginOnly = append(pluginOnly, kitshn.CardIssue{
			Kind:     IssuePoolEmpty,
			Severity: "critical",
			Detail:   "No active claude subscription account in local pool",
		})
	}
	if !coreHealthy {
		coreIssue := kitshn.CardIssue{
			Kind:     IssueCoreUnreachable,
			Severity: "warning",
			Detail:   "Local CLIProxyAPI core did not respond on loopback",
		}
		withAccounts = append(withAccounts, coreIssue)
		pluginOnly = append(pluginOnly, coreIssue)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	active := map[string]bool{}
	withAccounts = m.stampAndCap(withAccounts, nowMs, active)
	pluginOnly = m.stampAndCap(pluginOnly, nowMs, active)
	for key := range m.since {
		if !active[key] {
			delete(m.since, key)
		}
	}
	return Evaluation{WithAccounts: withAccounts, PluginOnly: pluginOnly}
}

func expiredKey(fileName string, expiredAt time.Time) string {
	return fileName + "\x00" + strconv.FormatInt(expiredAt.UnixMilli(), 10)
}

func evaluateSlot(
	slotID, provider string,
	files []AuthFileStatus,
	missingBound int,
	now time.Time,
	expiringWindow, expiredGrace, staleWindow time.Duration,
	firstExpiredSeen map[string]time.Time,
) ([]kitshn.CardIssue, bool) {
	total := len(files) + missingBound
	if total == 0 {
		return []kitshn.CardIssue{{
			Kind:     "accounts.logged_out",
			Severity: "critical",
			SlotID:   slotID,
			Detail:   fmt.Sprintf("No active %s subscription account in local pool", provider),
		}}, false
	}
	var (
		activeValid        int
		recentlyExpired    int
		hardExpired        int
		disabledCount      int
		expiringSoon       int
		staleCount         int
		earliestExpiry     *int64
		latestRecentExpiry *int64
	)
	for _, file := range files {
		if file.Disabled {
			disabledCount++
			continue
		}
		if file.ExpiredAt != nil && !file.ExpiredAt.After(now) {
			anchor := *file.ExpiredAt
			if seen, ok := firstExpiredSeen[expiredKey(file.FileName, *file.ExpiredAt)]; ok && seen.After(anchor) {
				anchor = seen
			}
			if now.Sub(anchor) <= expiredGrace {
				recentlyExpired++
				ms := file.ExpiredAt.UnixMilli()
				if latestRecentExpiry == nil || ms > *latestRecentExpiry {
					latestRecentExpiry = &ms
				}
			} else {
				hardExpired++
			}
			continue
		}
		activeValid++
		if file.ExpiredAt != nil && file.ExpiredAt.Sub(now) <= expiringWindow {
			expiringSoon++
			ms := file.ExpiredAt.UnixMilli()
			if earliestExpiry == nil || ms < *earliestExpiry {
				earliestExpiry = &ms
			}
		}
		if file.LastRefresh != nil && now.Sub(*file.LastRefresh) > staleWindow {
			staleCount++
		}
	}

	if activeValid == 0 {
		if recentlyExpired > 0 {
			return []kitshn.CardIssue{{
				Kind:      "accounts.expiring",
				Severity:  "warning",
				SlotID:    slotID,
				ExpiresAt: latestRecentExpiry,
				Detail:    fmt.Sprintf("%s token expired recently; waiting for background refresh", provider),
			}}, true
		}
		detail := fmt.Sprintf("All %d %s account(s) are expired or disabled; sign in again", total, provider)
		if missingBound > 0 && len(files) == 0 {
			detail = fmt.Sprintf("The %s account file for slot %s is missing; sign in again", provider, slotID)
		}
		return []kitshn.CardIssue{{
			Kind:     "accounts.logged_out",
			Severity: "critical",
			SlotID:   slotID,
			Detail:   detail,
		}}, false
	}

	var issues []kitshn.CardIssue
	broken := hardExpired + disabledCount + missingBound
	if broken > 0 {
		issues = append(issues, kitshn.CardIssue{
			Kind:     "accounts.error",
			Severity: "warning",
			SlotID:   slotID,
			Detail:   fmt.Sprintf("%d of %d %s account(s) expired, disabled, or missing", broken, total, provider),
		})
	}
	if expiringSoon == activeValid && earliestExpiry != nil {
		issues = append(issues, kitshn.CardIssue{
			Kind:      "accounts.expiring",
			Severity:  "warning",
			SlotID:    slotID,
			ExpiresAt: earliestExpiry,
			Detail:    fmt.Sprintf("%s token expiring soon; background refresh has not renewed it", provider),
		})
	}
	if staleCount == activeValid {
		issues = append(issues, kitshn.CardIssue{
			Kind:     "accounts.stale",
			Severity: "warning",
			SlotID:   slotID,
			Detail:   fmt.Sprintf("%s account has not refreshed recently", provider),
		})
	}
	return issues, true
}

func (m *Monitor) stampAndCap(raw []kitshn.CardIssue, nowMs int64, active map[string]bool) []kitshn.CardIssue {
	seen := map[string]bool{}
	out := make([]kitshn.CardIssue, 0, len(raw))
	for _, issue := range raw {
		key := issue.Kind + "\x00" + issue.SlotID
		if seen[key] {
			continue
		}
		seen[key] = true
		active[key] = true
		since, ok := m.since[key]
		if !ok {
			since = nowMs
			m.since[key] = since
		}
		issue.Since = since
		issue.Detail = kitshn.SanitizeIssueDetail(issue.Detail)
		out = append(out, issue)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].SlotID < out[j].SlotID
	})
	if len(out) > kitshn.MaxCardIssuesPerCard {
		out = out[:kitshn.MaxCardIssuesPerCard]
	}
	return out
}

func severityRank(severity string) int {
	if severity == "critical" {
		return 0
	}
	return 1
}

// EqualIssues compares two canonical CardIssue slices so unchanged polls skip redundant `card-issue` sends.
func EqualIssues(a, b []kitshn.CardIssue) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind ||
			a[i].Severity != b[i].Severity ||
			a[i].SlotID != b[i].SlotID ||
			a[i].Since != b[i].Since ||
			a[i].Detail != b[i].Detail {
			return false
		}
		if (a[i].ExpiresAt == nil) != (b[i].ExpiresAt == nil) {
			return false
		}
		if a[i].ExpiresAt != nil && *a[i].ExpiresAt != *b[i].ExpiresAt {
			return false
		}
	}
	return true
}
