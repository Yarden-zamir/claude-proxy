package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/placement"
)

// Run the test executable as a harmless `kitshn provider` process. No real
// daemon, native service, account, user settings or network provider is touched.
func TestMain(m *testing.M) {
	if notify := os.Getenv("PROXY_TEST_PROVIDER_NOTIFY"); notify != "" && len(os.Args) == 2 && os.Args[1] == "provider" {
		os.Exit(providerFixture(notify))
	}
	os.Exit(m.Run())
}

func providerFixture(notify string) int {
	decoder, encoder := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var request struct {
			ID, Type string
			Value    json.RawMessage
			Requests []struct {
				Key     string
				Headers map[string]string
			}
		}
		if err := decoder.Decode(&request); err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			return 1
		}
		data, _ := json.Marshal(map[string]any{"type": request.Type, "value": request.Value})
		res, err := http.Post(notify, "application/json", strings.NewReader(string(data)))
		if err != nil {
			return 1
		}
		_ = res.Body.Close()
		reply := map[string]any{"id": request.ID, "type": request.Type}
		switch request.Type {
		case "register":
			desired := map[string]placement.Parts{}
			if saved, exists := os.LookupEnv("PROXY_TEST_SAVED_MACHINE"); exists {
				desired[placement.Kind] = placement.Parts{Machine: json.RawMessage(saved)}
			}
			reply["protocol"], reply["identityHeaders"] = 2, []string{"x-proxy-fixture"}
			reply["machine"], reply["saved"] = map[string]string{"id": "test-machine-123"}, map[string]any{"desired": desired}
		case "check":
			var results []any
			for _, check := range request.Requests {
				result := map[string]any{"key": check.Key, "anonymous": true}
				if check.Headers["x-proxy-fixture"] == "synthetic-identity" {
					result = map[string]any{"key": check.Key, "levels": map[string]string{"proxy": "use"}, "subject": map[string]string{"type": "machine"}, "until": time.Now().Add(time.Minute).UnixMilli()}
				}
				results = append(results, result)
			}
			reply["results"] = results
		}
		if encoder.Encode(reply) != nil {
			return 1
		}
		if request.Type == "desired-set" {
			if encoder.Encode(map[string]any{"type": "desired", "kind": placement.Kind, "state": placement.Parts{Machine: request.Value}}) != nil {
				return 1
			}
		}
	}
}

func TestProviderBootstrapsOnceAndUsesTheDaemonForPublishingAccess(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(strconv.FormatBool(existing), func(t *testing.T) {
			dataDir := t.TempDir()
			const key = "synthetic-core-key"
			if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte(key), 0600); err != nil {
				t.Fatal(err)
			}
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Api-Key") != key || r.Header.Get("X-Proxy-Fixture") != "" {
					t.Error("publisher lost its local key or forwarded a visitor identity")
				}
				_, _ = io.WriteString(w, "synthetic-models")
			}))
			defer core.Close()
			_, portText, _ := net.SplitHostPort(strings.TrimPrefix(core.URL, "http://"))
			port, _ := strconv.Atoi(portText)
			seed, _ := json.Marshal(map[string]any{"enabled": true, "role": "publish", "proxyPort": port})
			if err := os.WriteFile(filepath.Join(dataDir, "initial-placement.json"), seed, 0600); err != nil {
				t.Fatal(err)
			}
			events := make(chan struct {
				Type  string
				Value json.RawMessage
			}, 20)
			notify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var event struct {
					Type  string
					Value json.RawMessage
				}
				if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
					t.Error(err)
				}
				events <- event
				w.WriteHeader(http.StatusNoContent)
			}))
			defer notify.Close()
			t.Setenv("PROXY_TEST_PROVIDER_NOTIFY", notify.URL)
			if existing {
				t.Setenv("PROXY_TEST_SAVED_MACHINE", "{}")
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			s, err := New(dataDir, executable)
			if err != nil {
				t.Fatal(err)
			}
			s.clientPath = filepath.Join(dataDir, "synthetic-claude", "settings.json")
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			s.listen = func(_, _ string) (net.Listener, error) { return listener, nil }
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			finished := make(chan error, 1)
			go func() { finished <- s.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-finished; err != nil {
					t.Error(err)
				}
			}()
			seeded, ready := false, false
			for !ready {
				select {
				case event := <-events:
					if event.Type == "desired-set" {
						seeded = true
						state, err := placement.Parse(placement.Parts{Machine: event.Value})
						if err != nil || state.Role != "publish" || state.ProxyPort != port {
							t.Fatal("initial placement changed before reaching Kitshn")
						}
					}
					ready = event.Type == "upsert" || existing && event.Type == "remove"
				case <-ctx.Done():
					t.Fatal("fixture provider never applied its placement")
				}
			}
			if seeded == existing {
				t.Fatal("installer state overrode Kitshn, or initial state was never sent")
			}
			if _, err := os.Stat(filepath.Join(dataDir, "initial-placement.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("bootstrap file survived the authoritative Kitshn state")
			}
			if !existing {
				for _, identity := range []string{"", "synthetic-identity"} {
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listener.Addr().String()+"/v1/models", nil)
					req.Header.Set("X-Proxy-Fixture", identity)
					res, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_ = res.Body.Close()
					want := http.StatusForbidden
					if identity != "" {
						want = http.StatusOK
					}
					if res.StatusCode != want {
						t.Fatalf("publisher access returned %d, want %d", res.StatusCode, want)
					}
				}
			}
		})
	}
}
