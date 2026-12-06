package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/deploy"
)

type githubFunc func(*http.Request) (*http.Response, error)

func (f githubFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newGateway is a release binary that passes the smoke check of a deploy.
const newGateway = "#!/bin/sh\necho 'proxy-gateway new kitshn-protocol 4.0.0'\n"

// fakeRelease serves one release with the gateway binary next for this platform.
func fakeRelease(next []byte) http.RoundTripper {
	asset := deploy.AssetName(runtime.GOOS, runtime.GOARCH)
	sum := sha256.Sum256(next)
	files := map[string][]byte{"1": []byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n"), "2": next}
	const prefix = "https://api.github.com/repos/" + deploy.Repository + "/releases/"
	return githubFunc(func(r *http.Request) (*http.Response, error) {
		body := []byte(nil)
		switch address := r.URL.String(); {
		case address == prefix+"latest":
			body, _ = json.Marshal(map[string]any{"tag_name": "v-0123456789ab", "assets": []map[string]any{
				{"name": deploy.SumsAsset, "url": prefix + "assets/1"},
				{"name": asset, "url": prefix + "assets/2"},
			}})
		case strings.HasPrefix(address, prefix+"assets/"):
			body = files[strings.TrimPrefix(address, prefix+"assets/")]
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	})
}

func TestDeployOpAnswersThenEndsRunForARestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake release binary is a shell script")
	}
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte("synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(dataDir, "bin", "proxy-gateway-v3")
	if err := os.MkdirAll(filepath.Dir(executable), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(executable, []byte("old gateway"), 0755); err != nil {
		t.Fatal(err)
	}
	saved, _ := json.Marshal(map[string]any{"machine": map[string]any{"enabled": true, "role": "local", "proxyPort": 1}})
	sockPath, events := startFakeDaemon(t, fakeDaemonConfig{
		savedState: saved,
		op: map[string]any{
			"op":     deploy.OpName,
			"caller": map[string]any{"leafId": "repo-1", "verifier": "repo", "externalId": "owner/claude-proxy"},
			"input":  map[string]any{"cardId": fakeCardID, "config": map[string]any{"release": "latest"}, "env": map[string]any{"RELEASE_TOKEN": "synthetic"}},
		},
	})
	t.Setenv("KITSHN_PLUGINS_SOCKET", sockPath)
	s, err := New(dataDir, filepath.Join(dataDir, "kitshn"))
	if err != nil {
		t.Fatal(err)
	}
	s.executable, s.transport = executable, fakeRelease([]byte(newGateway))
	s.clientPath = filepath.Join(dataDir, "synthetic-client.json")
	s.listen = func(string, string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- s.Run(ctx) }()

	// Run ends only after the result is on the socket; the connection closes with Run, so a result written
	// after that would never reach the daemon.
	select {
	case err := <-finished:
		if !errors.Is(err, ErrRestart) {
			t.Fatalf("Run ended with %v, want ErrRestart", err)
		}
	case <-ctx.Done():
		t.Fatal("Run did not end for the restart")
	}
	for answered := false; !answered; {
		select {
		case event := <-events:
			if event.Type != "result" {
				continue
			}
			var result deploy.Result
			if event.ID != "d1" || !event.OK || json.Unmarshal(event.Data, &result) != nil || !result.Changed {
				t.Fatalf("deploy result: %+v", event)
			}
			answered = true
		case <-ctx.Done():
			t.Fatal("the daemon never got the deploy result")
		}
	}
	if got, _ := os.ReadFile(executable); string(got) != newGateway {
		t.Fatalf("service path holds %q", got)
	}
}

func TestDeployOpForAnotherCardIsRefusedWithoutRestart(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte("synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	saved, _ := json.Marshal(map[string]any{"machine": map[string]any{}})
	sockPath, events := startFakeDaemon(t, fakeDaemonConfig{
		savedState: saved,
		op:         map[string]any{"op": deploy.OpName, "cardId": "someone-elses-card", "caller": map[string]any{}, "input": map[string]any{"cardId": "someone-elses-card"}},
	})
	t.Setenv("KITSHN_PLUGINS_SOCKET", sockPath)
	s, err := New(dataDir, filepath.Join(dataDir, "kitshn"))
	if err != nil {
		t.Fatal(err)
	}
	s.transport = githubFunc(func(*http.Request) (*http.Response, error) {
		t.Error("refused op downloaded")
		return nil, errors.New("no")
	})
	s.clientPath = filepath.Join(dataDir, "synthetic-client.json")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- s.Run(ctx) }()
	for {
		select {
		case event := <-events:
			if event.Type != "result" {
				continue
			}
			if event.OK || !strings.Contains(event.Error, "this machine's claude-proxy card") {
				t.Fatalf("op for another card: %+v", event)
			}
			select {
			case err := <-finished:
				t.Fatalf("a refused op ended Run: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			cancel()
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
			return
		case <-ctx.Done():
			t.Fatal("no result for the refused op")
		}
	}
}
