package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// watchedCore serves the management API with the key that its config file holds, as CLIProxyAPI does.
func watchedCore(t *testing.T, config string, handler http.HandlerFunc) *Client {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`(?m)^  secret-key: "([^"]+)"`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := os.ReadFile(path)
		match := secret.FindSubmatch(data)
		switch {
		case match == nil:
			http.Error(w, "404 page not found", 404)
		case r.Header.Get("Authorization") != "Bearer "+string(match[1]):
			http.Error(w, `{"error":"invalid management key"}`, 401)
		default:
			handler(w, r)
		}
	}))
	t.Cleanup(server.Close)
	address, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(address.Port())
	return New(dir, func() int { return port })
}

func TestTurnsTheManagementAPIOnOnceAndReadsAccounts(t *testing.T) {
	client := watchedCore(t, "config-version: 8\nmanagement:\n  allow-remote: false\naccess:\n  api-keys: [\"k\"]\n", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v8/management/credentials" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"files":[{"name":"a.json","provider":"claude","email":"a@example.com","requires_sign_in":true,"quota":{"signals":{"X":"1"}}}]}`))
	})
	list, err := client.Accounts(context.Background())
	if err != nil || len(list) != 1 || list[0].ID != "a.json" || !list[0].SignInNeeded || list[0].Quota.Signals["X"] != "1" {
		t.Fatalf("%+v %v", list, err)
	}
	info, err := os.Stat(filepath.Join(client.DataDir, KeyFile))
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		t.Fatalf("the management key is not private: %v %v", info, err)
	}
	config, _ := os.ReadFile(filepath.Join(client.DataDir, "config.yaml"))
	if !strings.Contains(string(config), "allow-remote: false") || !strings.Contains(string(config), `api-keys: ["k"]`) || strings.Count(string(config), "secret-key") != 1 {
		t.Fatalf("the config changed too much:\n%s", config)
	}
}

type counted struct {
	next http.RoundTripper
	sent *int
}

func (c counted) RoundTrip(r *http.Request) (*http.Response, error) {
	*c.sent++
	return c.next.RoundTrip(r)
}

func TestNeverReplacesAManagementKeyOfSomebodyElse(t *testing.T) {
	const config = "management:\n  allow-remote: false\n  secret-key: \"theirs\"\n"
	client := watchedCore(t, config, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"files":[]}`)) })
	sent := 0
	client.HTTP.Transport = counted{client.HTTP.Transport, &sent}
	for range 10 {
		if _, err := client.Accounts(context.Background()); !errors.Is(err, ErrKey) {
			t.Fatalf("got %v", err)
		}
	}
	if sent != 1 {
		t.Fatalf("sent a wrong key %d times, and the core locks the machine out after 5", sent)
	}
	if now, _ := os.ReadFile(filepath.Join(client.DataDir, "config.yaml")); string(now) != config {
		t.Fatalf("changed the config:\n%s", now)
	}
	if err := os.WriteFile(filepath.Join(client.DataDir, KeyFile), []byte("theirs"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Accounts(context.Background()); err != nil {
		t.Fatalf("the right key does not work at once: %v", err)
	}
}

func TestALockoutDoesNotCondemnTheRightKey(t *testing.T) {
	locked := true
	client := watchedCore(t, "management:\n  secret-key: \"x\"\n", func(w http.ResponseWriter, _ *http.Request) {
		if locked {
			w.WriteHeader(403)
		}
		_, _ = w.Write([]byte(`{"files":[]}`))
	})
	if err := os.WriteFile(filepath.Join(client.DataDir, KeyFile), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Accounts(context.Background()); !errors.Is(err, ErrKey) {
		t.Fatalf("got %v", err)
	}
	locked = false
	if _, err := client.Accounts(context.Background()); err != nil {
		t.Fatalf("the right key stays refused after the lockout: %v", err)
	}
}

func TestEnableManagementEditsOnlyItsOwnLine(t *testing.T) {
	for before, after := range map[string]string{
		"server:\n  port: 1\n": "server:\n  port: 1\n\nmanagement:\n  allow-remote: false\n  secret-key: \"K\"\n",
		"management:\n  secret-key: \"\" # off\n  allow-remote: false\noauth:\n  secret-key: keep\n": "management:\n  secret-key: \"K\"\n  allow-remote: false\noauth:\n  secret-key: keep\n",
		"management:\n  allow-remote: false\n\n# note\naccess: {}\n":                                 "management:\n  secret-key: \"K\"\n  allow-remote: false\n\n# note\naccess: {}\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		_ = os.WriteFile(path, []byte(before), 0600)
		if err := enableManagement(path, "K"); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != after {
			t.Errorf("got:\n%s\nwant:\n%s", got, after)
		}
	}
	for _, refused := range []string{"management: {allow-remote: false}\n", "{\"port\": 1}\n", "remote-management:\n  secret-key: \"\"\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		_ = os.WriteFile(path, []byte(refused), 0600)
		if enableManagement(path, "K") == nil {
			t.Errorf("edited a config it does not understand: %s", refused)
		}
	}
}

// A core before 8.1.35 loses sight of a replaced config on Linux. Each more replacement would only hide it longer.
func TestACoreThatMissesItsKeyIsNamedAndItsConfigIsWrittenOnce(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	address, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(address.Port())
	client := New(t.TempDir(), func() int { return port })
	path := filepath.Join(client.DataDir, "config.yaml")
	if err := os.WriteFile(path, []byte("management:\n  allow-remote: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Accounts(context.Background()); !errors.Is(err, ErrOff) {
		t.Fatal(err)
	}
	first, _ := os.Stat(path)
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _ = client.Accounts(short)
	if second, err := os.Stat(path); err != nil || !os.SameFile(first, second) {
		t.Fatalf("the config was replaced again: %v", err)
	}
}

func TestSignInAnswers(t *testing.T) {
	status := `{"status":"wait"}`
	client := watchedCore(t, "management:\n  secret-key: \"x\"\n", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v8/management/oauth/auth-url":
			if r.URL.Query().Get("provider") != "xai" || r.URL.Query().Get("name") != "old.json" {
				t.Errorf("query %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"status":"ok","url":"https://accounts.x.ai/d","state":"s","flow":"device","user_code":"AB-CD","expires_in":60}`))
		case "/v8/management/oauth/status":
			_, _ = w.Write([]byte(status))
		default:
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"status":"error","error":"oauth flow is already completed"}`))
		}
	})
	if err := os.WriteFile(filepath.Join(client.DataDir, KeyFile), []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if login, err := client.StartLogin(ctx, "xai", "old.json"); err != nil || login.UserCode != "AB-CD" || login.ExpiresIn != 60 {
		t.Fatalf("%+v %v", login, err)
	}
	if done, err := client.LoginDone(ctx, "s"); done || err != nil {
		t.Fatalf("a pending sign-in: %v %v", done, err)
	}
	status = `{"status":"error","error":"Authenticated account does not match target credential"}`
	if _, err := client.LoginDone(ctx, "s"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("got %v", err)
	}
	if err := client.Callback(ctx, "s", "c", ""); err == nil || err.Error() != "oauth flow is already completed" {
		t.Fatalf("got %v", err)
	}
	unreachable := New(client.DataDir, func() int { return 1 })
	if _, err := unreachable.Accounts(ctx); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
}
