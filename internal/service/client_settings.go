package service

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
)

// Only these two user-level Claude settings belong to the proxy. Project
// settings and unrelated user preferences remain under their existing owners.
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
	environment := make(map[string]any)
	if old, exists := settings["env"]; exists {
		var valid bool
		environment, valid = old.(map[string]any)
		if !valid {
			return errors.New("existing Claude environment settings are not an object")
		}
	}
	keyFile := filepath.Join(dataDir, "client-key")
	helper := "cat '" + strings.ReplaceAll(keyFile, "'", "'\\''") + "'"
	if runtime.GOOS == "windows" {
		script := "[Console]::Write(([IO.File]::ReadAllText('" + strings.ReplaceAll(keyFile, "'", "''") + "')).Trim())"
		units := utf16.Encode([]rune(script))
		encoded := make([]byte, len(units)*2)
		for i, unit := range units {
			binary.LittleEndian.PutUint16(encoded[i*2:], unit)
		}
		helper = "powershell.exe -NoProfile -EncodedCommand " + base64.StdEncoding.EncodeToString(encoded)
	}
	if settings["apiKeyHelper"] == helper && environment["ANTHROPIC_BASE_URL"] == baseURL {
		return nil
	}
	if settings == nil {
		settings = make(map[string]any)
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
	settings["env"], settings["apiKeyHelper"] = environment, helper
	return writeClientSettings(path, settings)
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

// RestoreClient restores the two proxy-owned settings from the first backup.
// Preferences changed since installation, including other env keys, survive.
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
	if len(environment) == 0 {
		delete(settings, "env")
	} else {
		settings["env"] = environment
	}
	return writeClientSettings(path, settings)
}
