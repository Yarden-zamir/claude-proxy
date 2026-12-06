package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const syntheticClientKey = "synthetic-client-key"

func dataDirWithKey(t *testing.T) string {
	t.Helper()
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte(syntheticClientKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dataDir
}

func readSettings(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	var settings map[string]any
	if err != nil || json.Unmarshal(data, &settings) != nil {
		t.Fatal("could not read synthetic Claude settings")
	}
	return settings
}

func TestClientConfigurationKeepsTheClaudeLoginAndUnrelatedSettings(t *testing.T) {
	dataDir := dataDirWithKey(t)
	path := filepath.Join(t.TempDir(), "settings.json")
	original := []byte(`{"apiKeyHelper":"old helper","env":{"OTHER_SETTING":"kept","ANTHROPIC_CUSTOM_HEADERS":"x-tenant: kept\nX-Api-Key: stale"},"permissions":{"defaultMode":"acceptEdits"}}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"http://127.0.0.1:8317", "http://127.0.0.1:8318"} {
		if err := configureClient(path, dataDir, base); err != nil {
			t.Fatal(err)
		}
	}
	settings := readSettings(t, path)
	env := settings["env"].(map[string]any)
	if _, exists := settings["apiKeyHelper"]; exists {
		t.Fatal("an apiKeyHelper still replaces the claude.ai login")
	}
	if env["ANTHROPIC_CUSTOM_HEADERS"] != "x-tenant: kept\nx-api-key: "+syntheticClientKey {
		t.Fatalf("custom headers lost a user line or kept a stale key: %q", env["ANTHROPIC_CUSTOM_HEADERS"])
	}
	if env["OTHER_SETTING"] != "kept" || env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8318" || settings["permissions"].(map[string]any)["defaultMode"] != "acceptEdits" {
		t.Fatal("proxy setup overwrote unrelated user settings")
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatal("settings that hold the client key are readable by other users")
	}
	backup, _ := os.ReadFile(filepath.Join(dataDir, "claude-settings.before-provider.json"))
	if string(backup) != string(original) {
		t.Fatal("a role change overwrote the original settings backup")
	}
}

func TestClientConfigurationRefusesAMissingKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := configureClient(path, t.TempDir(), "http://127.0.0.1:8317"); err == nil {
		t.Fatal("configured Claude without a client key")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a failed configuration wrote Claude settings")
	}
}

func TestClientConfigurationPreservesAnExistingSettingsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks requires extra Windows privileges")
	}
	dir, dataDir := t.TempDir(), dataDirWithKey(t)
	target, link := filepath.Join(dir, "real-settings.json"), filepath.Join(dir, "settings.json")
	if err := os.WriteFile(target, []byte(`{"env":{"OTHER":"kept"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := configureClient(link, dataDir, "http://127.0.0.1:8317"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("configuration replaced the user's settings symlink")
	}
	env := readSettings(t, target)["env"].(map[string]any)
	if env["OTHER"] != "kept" || env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8317" {
		t.Fatal("configuration did not update the symlink target safely")
	}
}

func TestRestoreClientChangesOnlyTheOwnedSettings(t *testing.T) {
	for _, hadSettings := range []bool{false, true} {
		dataDir := dataDirWithKey(t)
		path := filepath.Join(t.TempDir(), "settings.json")
		if hadSettings {
			if err := os.WriteFile(path, []byte(`{"apiKeyHelper":"original helper","env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:19000","ANTHROPIC_CUSTOM_HEADERS":"x-api-key: original","EXISTING":"old"},"theme":"old"}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := configureClient(path, dataDir, "http://127.0.0.1:8317"); err != nil {
			t.Fatal(err)
		}
		settings := readSettings(t, path)
		settings["theme"] = "changed later"
		env := settings["env"].(map[string]any)
		env["EXISTING"] = "changed later"
		env["ANTHROPIC_CUSTOM_HEADERS"] = env["ANTHROPIC_CUSTOM_HEADERS"].(string) + "\nx-tenant: added later"
		if err := writeClientSettings(path, settings); err != nil {
			t.Fatal(err)
		}
		if err := RestoreClient(path, dataDir); err != nil {
			t.Fatal(err)
		}
		settings = readSettings(t, path)
		env = settings["env"].(map[string]any)
		if settings["theme"] != "changed later" || env["EXISTING"] != "changed later" {
			t.Fatal("rollback overwrote later unrelated preferences")
		}
		if hadSettings {
			if settings["apiKeyHelper"] != "original helper" || env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:19000" || env["ANTHROPIC_CUSTOM_HEADERS"] != "x-tenant: added later\nx-api-key: original" {
				t.Fatal("rollback lost original proxy-owned settings")
			}
			continue
		}
		if _, exists := settings["apiKeyHelper"]; exists {
			t.Fatal("rollback added a helper")
		}
		if _, exists := env["ANTHROPIC_BASE_URL"]; exists {
			t.Fatal("rollback kept the provider URL")
		}
		if env["ANTHROPIC_CUSTOM_HEADERS"] != "x-tenant: added later" {
			t.Fatal("rollback kept the provider key or lost a later header")
		}
	}
}
