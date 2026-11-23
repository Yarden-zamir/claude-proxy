package service

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Yarden-zamir/claude-proxy/internal/gateway"
)

// keyHeader carries the proxy client key. Claude Code keeps its claude.ai login in
// Authorization, so claude.ai connectors still load. The proxy replaces both headers
// with the selected account before a request leaves this machine.
const keyHeader = "x-api-key"

// The proxy owns only ANTHROPIC_BASE_URL, the x-api-key line of
// ANTHROPIC_CUSTOM_HEADERS and the absence of apiKeyHelper in user-level Claude
// settings. Project settings and unrelated user preferences keep their owners.
//
// Limit: the key is copied into the settings file, so a key rotation reaches
// Claude only when the provider writes the settings again (on its next start).
// Revisit if Claude Code gains a command-based source for custom headers.
func configureClient(path, dataDir, baseURL string) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return errors.New("cannot resolve the existing Claude settings link")
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	settings := make(map[string]any)
	before, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(before) > 0 && json.Unmarshal(before, &settings) != nil {
		return errors.New("existing Claude settings are not valid JSON")
	}
	if settings == nil {
		settings = make(map[string]any)
	}
	environment := make(map[string]any)
	if old, exists := settings["env"]; exists {
		var valid bool
		environment, valid = old.(map[string]any)
		if !valid {
			return errors.New("existing Claude environment settings are not an object")
		}
	}
	key, err := gateway.ReadKey(filepath.Join(dataDir, "client-key"))
	if err != nil {
		return err
	}
	current, err := headerLines(environment["ANTHROPIC_CUSTOM_HEADERS"])
	if err != nil {
		return err
	}
	headers := strings.Join(append(keyLines(current, false), keyHeader+": "+key), "\n")
	_, hasHelper := settings["apiKeyHelper"]
	if !hasHelper && environment["ANTHROPIC_BASE_URL"] == baseURL && environment["ANTHROPIC_CUSTOM_HEADERS"] == headers {
		return nil
	}
	backup := filepath.Join(dataDir, "claude-settings.before-provider.json")
	if len(before) == 0 {
		before = []byte("{}\n")
	}
	f, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		_, writeErr := f.Write(before)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	environment["ANTHROPIC_BASE_URL"] = baseURL
	environment["ANTHROPIC_CUSTOM_HEADERS"] = headers
	settings["env"] = environment
	// An apiKeyHelper replaces the claude.ai login and turns off claude.ai connectors.
	delete(settings, "apiKeyHelper")
	return writeClientSettings(path, settings)
}

// headerLines splits ANTHROPIC_CUSTOM_HEADERS, which holds one "Name: Value" pair per line.
func headerLines(value any) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	text, valid := value.(string)
	if !valid {
		return nil, errors.New("existing Claude custom headers are not a string")
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// keyLines returns the x-api-key lines when wanted is true, and all other lines otherwise.
func keyLines(lines []string, wanted bool) []string {
	var matched []string
	for _, line := range lines {
		name, _, _ := strings.Cut(line, ":")
		if strings.EqualFold(strings.TrimSpace(name), keyHeader) == wanted {
			matched = append(matched, line)
		}
	}
	return matched
}

func writeClientSettings(path string, settings map[string]any) error {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".proxy-settings-")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, writeErr := temporary.Write(append(data, '\n'))
	closeErr := temporary.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(temporary.Name(), path)
}

// RestoreClient restores the proxy-owned settings from the first backup.
// Preferences changed since installation, including other env keys and other
// custom header lines, survive.
func RestoreClient(path, dataDir string) error {
	before, err := os.ReadFile(filepath.Join(dataDir, "claude-settings.before-provider.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var original map[string]any
	if json.Unmarshal(before, &original) != nil {
		return errors.New("the original Claude settings backup is invalid")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
	}
	current, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var settings map[string]any
	if json.Unmarshal(current, &settings) != nil || settings == nil {
		return errors.New("existing Claude settings are not a JSON object")
	}
	if helper, exists := original["apiKeyHelper"]; exists {
		settings["apiKeyHelper"] = helper
	} else {
		delete(settings, "apiKeyHelper")
	}
	environment := make(map[string]any)
	if value, exists := settings["env"]; exists {
		var valid bool
		environment, valid = value.(map[string]any)
		if !valid {
			return errors.New("existing Claude environment settings are not an object")
		}
	}
	originalEnv, _ := original["env"].(map[string]any)
	if baseURL, exists := originalEnv["ANTHROPIC_BASE_URL"]; exists {
		environment["ANTHROPIC_BASE_URL"] = baseURL
	} else {
		delete(environment, "ANTHROPIC_BASE_URL")
	}
	currentHeaders, err := headerLines(environment["ANTHROPIC_CUSTOM_HEADERS"])
	if err != nil {
		return err
	}
	originalHeaders, err := headerLines(originalEnv["ANTHROPIC_CUSTOM_HEADERS"])
	if err != nil {
		return errors.New("the original Claude custom headers backup is invalid")
	}
	if headers := append(keyLines(currentHeaders, false), keyLines(originalHeaders, true)...); len(headers) > 0 {
		environment["ANTHROPIC_CUSTOM_HEADERS"] = strings.Join(headers, "\n")
	} else {
		delete(environment, "ANTHROPIC_CUSTOM_HEADERS")
	}
	if len(environment) == 0 {
		delete(settings, "env")
	} else {
		settings["env"] = environment
	}
	return writeClientSettings(path, settings)
}
