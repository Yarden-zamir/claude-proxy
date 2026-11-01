package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestClientConfigurationPreservesUnrelatedSettingsAndTheOriginalBackup(t *testing.T) {
	dataDir := t.TempDir()
	path := filepath.Join(t.TempDir(), "settings.json")
	original := []byte(`{"env":{"OTHER_SETTING":"kept"},"permissions":{"defaultMode":"acceptEdits"}}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"http://127.0.0.1:8317", "http://127.0.0.1:8318"} {
		if err := configureClient(path, dataDir, base); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	var settings struct {
		Env         map[string]string
		Permissions map[string]string
	}
	if json.Unmarshal(data, &settings) != nil || settings.Env["OTHER_SETTING"] != "kept" || settings.Env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8318" || settings.Permissions["defaultMode"] != "acceptEdits" {
		t.Fatal("proxy setup overwrote unrelated user settings")
	}
	backup, _ := os.ReadFile(filepath.Join(dataDir, "claude-settings.before-provider.json"))
	if string(backup) != string(original) {
		t.Fatal("a role change overwrote the original settings backup")
	}
}

func TestClientConfigurationPreservesAnExistingSettingsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks requires extra Windows privileges")
	}
	dir, dataDir := t.TempDir(), t.TempDir()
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
	data, err := os.ReadFile(target)
	var settings struct{ Env map[string]string }
	if err != nil || json.Unmarshal(data, &settings) != nil || settings.Env["OTHER"] != "kept" || settings.Env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:8317" {
		t.Fatal("configuration did not update the symlink target safely")
	}
}

func TestRestoreClientChangesOnlyTheTwoOwnedKeys(t *testing.T) {
	for _, hadSettings := range []bool{false, true} {
		dataDir := t.TempDir()
		path := filepath.Join(t.TempDir(), "settings.json")
		if hadSettings {
			if err := os.WriteFile(path, []byte(`{"apiKeyHelper":"original helper","env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:19000","EXISTING":"old"},"theme":"old"}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := configureClient(path, dataDir, "http://127.0.0.1:8317"); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		var settings map[string]any
		if err := json.Unmarshal(data, &settings); err != nil {
			t.Fatal(err)
		}
		settings["theme"] = "changed later"
		settings["env"].(map[string]any)["EXISTING"] = "changed later"
		if err := writeClientSettings(path, settings); err != nil {
			t.Fatal(err)
		}
		if err := RestoreClient(path, dataDir); err != nil {
			t.Fatal(err)
		}
		data, _ = os.ReadFile(path)
		settings = nil
		if err := json.Unmarshal(data, &settings); err != nil {
			t.Fatal(err)
		}
		env := settings["env"].(map[string]any)
		if settings["theme"] != "changed later" || env["EXISTING"] != "changed later" {
			t.Fatal("rollback overwrote later unrelated preferences")
		}
		if hadSettings {
			if settings["apiKeyHelper"] != "original helper" || env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:19000" {
				t.Fatal("rollback lost original proxy-owned settings")
			}
		} else if _, exists := settings["apiKeyHelper"]; exists {
			t.Fatal("rollback kept the provider helper")
		} else if _, exists := env["ANTHROPIC_BASE_URL"]; exists {
			t.Fatal("rollback kept the provider URL")
		}
	}
}
