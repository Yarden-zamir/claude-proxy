// Package accounts manages CLIProxyAPI subscription account slots, auth-file health monitoring
// (`card-issue`), guided remote sign-in (`claude-proxy.login`), and sign-out (`claude-proxy.logout`).
// OAuth tokens and account identifiers stay strictly on the local machine and never leave in logs or issues.
package accounts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

const (
	ProviderClaude = "claude"
	ProviderCodex  = "codex"

	LoginOp  = "claude-proxy.login"
	LogoutOp = "claude-proxy.logout"

	IssuePoolEmpty       = "claude-proxy.pool_empty"
	IssueCoreUnreachable = "claude-proxy.core_unreachable"

	slotStoreFile = "account-slots.json"
)

// AuthOrigins are the exact https origins that guided logins may open in the kitshn map UI.
var AuthOrigins = []string{
	"https://claude.ai",
	"https://auth.openai.com",
}

// ManifestIssues declares claude-proxy's custom Health issue kinds for protocol 4.6+ daemons.
var ManifestIssues = []kitshn.IssueDecl{
	{
		Kind:            IssuePoolEmpty,
		Label:           "Claude proxy has no healthy subscription accounts",
		DefaultSeverity: "critical",
	},
	{
		Kind:            IssueCoreUnreachable,
		Label:           "Local CLIProxyAPI core is unreachable",
		DefaultSeverity: "warning",
	},
}

// SlotBinding maps a named account slot (e.g. `claude_work`) to its provider and local auth filenames.
type SlotBinding struct {
	Provider string   `json:"provider"`
	Files    []string `json:"files,omitempty"`
}

// NormalizeProvider maps provider aliases to CLIProxyAPI's canonical provider names.
func NormalizeProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "claude", "anthropic":
		return ProviderClaude
	case "codex", "openai", "chatgpt":
		return ProviderCodex
	default:
		return ""
	}
}

// IsPoolSlot reports whether slotID is a base pool slot (`claude` or `codex`) that tracks unbound files of its provider.
func IsPoolSlot(slotID string) bool {
	return slotID == ProviderClaude || slotID == ProviderCodex
}

// ProviderForSlot resolves the CLIProxyAPI provider for slotID using explicit bindings first, then naming conventions.
func ProviderForSlot(slotID string, bindings map[string]SlotBinding) (string, bool) {
	if !kitshn.ValidAccountSlotID(slotID) {
		return "", false
	}
	if IsPoolSlot(slotID) {
		return slotID, true
	}
	if b, ok := bindings[slotID]; ok {
		if p := NormalizeProvider(b.Provider); p != "" {
			return p, true
		}
	}
	switch {
	case slotID == "claude" || strings.HasPrefix(slotID, "claude_") ||
		slotID == "anthropic" || strings.HasPrefix(slotID, "anthropic_"):
		return ProviderClaude, true
	case slotID == "codex" || strings.HasPrefix(slotID, "codex_") ||
		slotID == "openai" || strings.HasPrefix(slotID, "openai_"):
		return ProviderCodex, true
	default:
		return "", false
	}
}

func validAuthFileName(name string) bool {
	if !filepath.IsLocal(name) || !strings.HasSuffix(name, ".json") {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	return filepath.Base(name) == name
}

// Only unbound files belong to the base pool for monitoring and logout.
func boundFiles(bindings map[string]SlotBinding) map[string]bool {
	files := make(map[string]bool)
	for _, binding := range bindings {
		for _, name := range binding.Files {
			files[name] = true
		}
	}
	return files
}

// SlotStore persists named slot-to-auth-file bindings in `<dataDir>/account-slots.json` (mode 0600).
type SlotStore struct {
	mu      sync.Mutex
	dataDir string
}

func NewSlotStore(dataDir string) *SlotStore {
	return &SlotStore{dataDir: dataDir}
}

func (s *SlotStore) Load() (map[string]SlotBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *SlotStore) loadLocked() (map[string]SlotBinding, error) {
	path := filepath.Join(s.dataDir, slotStoreFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]SlotBinding{}, nil
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]SlotBinding
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, errors.New("invalid account slot bindings")
	}
	clean := make(map[string]SlotBinding, len(raw))
	owners := make(map[string]string)
	for slotID, binding := range raw {
		provider := NormalizeProvider(binding.Provider)
		if expected, ok := ProviderForSlot(slotID, nil); !ok || provider != expected {
			return nil, errors.New("invalid account slot binding")
		}
		if IsPoolSlot(slotID) {
			if len(binding.Files) > 0 {
				return nil, errors.New("invalid pool slot binding")
			}
			clean[slotID] = SlotBinding{Provider: provider}
			continue
		}
		var files []string
		for _, name := range binding.Files {
			if !validAuthFileName(name) || (owners[name] != "" && owners[name] != slotID) {
				return nil, errors.New("invalid account file binding")
			}
			owners[name] = slotID
			if !slices.Contains(files, name) {
				files = append(files, name)
			}
		}
		clean[slotID] = SlotBinding{Provider: provider, Files: files}
	}
	return clean, nil
}

// Bind records a slot after login. Pool slots record only that the slot is tracked (never claiming individual files,
// and never taking a file already owned by a named slot).
func (s *SlotStore) Bind(slotID, provider, fileName string) error {
	if !kitshn.ValidAccountSlotID(slotID) || !validAuthFileName(fileName) {
		return errors.New("invalid account slot binding")
	}
	provider = NormalizeProvider(provider)
	if expected, ok := ProviderForSlot(slotID, nil); !ok || provider != expected {
		return errors.New("unsupported account provider")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bindings, err := s.loadLocked()
	if err != nil {
		return err
	}
	for other, binding := range bindings {
		if other != slotID && slices.Contains(binding.Files, fileName) {
			return errors.New("account already belongs to another slot")
		}
	}
	if IsPoolSlot(slotID) {
		bindings[slotID] = SlotBinding{Provider: provider}
		return s.saveLocked(bindings)
	}
	entry := bindings[slotID]
	entry.Provider = provider
	if !slices.Contains(entry.Files, fileName) {
		entry.Files = append(entry.Files, fileName)
	}
	bindings[slotID] = entry
	return s.saveLocked(bindings)
}

// Clear empties slotID's bound files while keeping slotID tracked so health monitoring reports it as logged out
// instead of omitting it (which kitshn renders as Ready).
func (s *SlotStore) Clear(slotID, provider string) error {
	if !kitshn.ValidAccountSlotID(slotID) {
		return errors.New("invalid account slot binding")
	}
	provider = NormalizeProvider(provider)
	if expected, ok := ProviderForSlot(slotID, nil); !ok || provider != expected {
		return errors.New("unsupported account provider")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bindings, err := s.loadLocked()
	if err != nil {
		return err
	}
	bindings[slotID] = SlotBinding{Provider: provider}
	return s.saveLocked(bindings)
}

func (s *SlotStore) saveLocked(bindings map[string]SlotBinding) error {
	data, err := json.MarshalIndent(bindings, "", "  ")
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(s.dataDir, "."+slotStoreFile+"-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(append(data, '\n')); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), filepath.Join(s.dataDir, slotStoreFile))
}
