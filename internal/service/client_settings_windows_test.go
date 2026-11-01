package service

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsClientKeyHelperHandlesLiteralPaths(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "a & %TEMP% ' $(literal)")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	const key = "synthetic-windows-key"
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(t.TempDir(), "settings.json")
	if err := configureClient(settingsPath, dataDir, "http://127.0.0.1:8317"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(settingsPath)
	var settings struct{ ApiKeyHelper string }
	if err != nil || json.Unmarshal(data, &settings) != nil {
		t.Fatal("could not read synthetic client settings")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "cmd.exe", "/D", "/S", "/C", settings.ApiKeyHelper).Output()
	if err != nil || string(output) != key {
		t.Fatalf("Windows helper changed the literal path or key: %v", err)
	}
}
