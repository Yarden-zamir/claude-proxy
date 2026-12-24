package core

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	recipe "github.com/Yarden-zamir/claude-proxy"
)

// TestRealCore runs the provider table against a real CLIProxyAPI with no accounts. Run it before each new core
// version: CORE_BIN=/path/to/cli-proxy-api go test ./internal/core -run RealCore -v
func TestRealCore(t *testing.T) {
	binary := os.Getenv("CORE_BIN")
	if binary == "" {
		t.Skip("CORE_BIN names no CLIProxyAPI")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	dir := t.TempDir()
	config := "config-version: 8\nserver:\n  host: \"127.0.0.1\"\n  port: " + strconv.Itoa(port) + "\nmanagement:\n  allow-remote: false\noauth:\n  auth-dir: \"" + filepath.Join(dir, "auth") + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "auth"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "-config", filepath.Join(dir, "config.yaml"))
	command.Dir = dir
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	client := New(dir, func() int { return port })
	for try := 0; ; try++ {
		if _, err = client.Accounts(ctx); err == nil {
			break
		}
		if try == 40 {
			t.Fatalf("the core never opened its management API: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	fixture := `{"type":"claude","email":"someone@example.com","access_token":"x","refresh_token":"y","expired":"2099-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "auth", "claude-fixture.json"), []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	seen := false
	for try := 0; try < 40 && !seen; try++ {
		time.Sleep(250 * time.Millisecond)
		list, _ := client.Accounts(ctx)
		seen = len(list) == 1 && list[0].Email == "someone@example.com" && list[0].Provider == "claude" && !list[0].SignInNeeded && !list[0].QuotaBlocked
	}
	if !seen {
		t.Fatal("the core did not list the account")
	}
	if err := client.Remove(ctx, "claude-fixture.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "auth", "claude-fixture.json")); !os.IsNotExist(err) {
		t.Error("the account file is still there")
	}
	if running, err := client.Running(ctx); err != nil || running != 0 {
		t.Errorf("running calls: %d %v", running, err)
	}
	for _, provider := range recipe.Providers() {
		login, err := client.StartLogin(ctx, provider.ID, "")
		if err != nil {
			t.Errorf("%s: %v", provider.ID, err)
			continue
		}
		if !strings.HasPrefix(login.URL, provider.SignIn+"/") {
			t.Errorf("%s opens another site than %s", provider.ID, provider.SignIn)
		}
		if done, err := client.LoginDone(ctx, login.State); done || err != nil {
			t.Errorf("%s: a new sign-in is not pending: %v %v", provider.ID, done, err)
		}
		if err := client.CancelLogin(ctx, login.State); err != nil {
			t.Errorf("%s: cancel: %v", provider.ID, err)
		}
		t.Logf("%-12s %s, code %v", provider.ID, provider.SignIn, login.UserCode != "")
	}
}
