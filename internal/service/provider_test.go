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
	sentRecovery := false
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
				parts := placement.Parts{Machine: json.RawMessage(saved)}
				if shared := os.Getenv("PROXY_TEST_SAVED_SHARED"); shared != "" {
					parts.Shared = json.RawMessage(shared)
				}
				desired[placement.Kind] = parts
			}
			reply["graceMs"] = 60000
			reply["protocol"], reply["identityHeaders"] = 2, []string{"x-proxy-fixture"}
			reply["machine"], reply["saved"] = map[string]string{"id": "test-machine-123"}, map[string]any{"desired": desired}
		case "desired-init":
			reply["initialized"] = os.Getenv("PROXY_TEST_INIT_RACE") == ""
			if os.Getenv("PROXY_TEST_INIT_UNSUPPORTED") != "" {
				reply["type"], reply["error"] = "error", "unknown request type"
			}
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
		if !sentRecovery && (request.Type == "upsert" || request.Type == "remove") && os.Getenv("PROXY_TEST_RECOVERY_MACHINE") != "" {
			sentRecovery = true
			if encoder.Encode(map[string]any{"type": "desired", "kind": placement.Kind, "state": placement.Parts{Machine: json.RawMessage(os.Getenv("PROXY_TEST_RECOVERY_MACHINE"))}}) != nil {
				return 1
			}
		}
		if request.Type == "desired-init" && os.Getenv("PROXY_TEST_INIT_UNSUPPORTED") == "" {
			if owner := os.Getenv("PROXY_TEST_INIT_RACE"); owner != "" {
				request.Value = json.RawMessage(owner)
			}
			if encoder.Encode(map[string]any{"type": "desired", "kind": placement.Kind, "state": placement.Parts{Machine: request.Value}}) != nil {
				return 1
			}
		}
	}
}

func TestProviderBootstrapsOnceAndUsesTheDaemonForPublishingAccess(t *testing.T) {
	for _, test := range []struct {
		name                        string
		existing, race, unsupported bool
	}{
		{name: "absent"}, {name: "existing", existing: true}, {name: "concurrent owner disable", race: true}, {name: "old daemon", unsupported: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			existing := test.existing
			if test.race {
				t.Setenv("PROXY_TEST_INIT_RACE", "{}")
			}
			if test.unsupported {
				t.Setenv("PROXY_TEST_INIT_UNSUPPORTED", "true")
			}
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
					if event.Type == "desired-init" {
						seeded = true
						state, err := placement.Parse(placement.Parts{Machine: event.Value})
						if err != nil || state.Role != "publish" || state.ProxyPort != port {
							t.Fatal("initial placement changed before reaching Kitshn")
						}
					}
					ready = event.Type == "upsert" || (existing || test.race || test.unsupported) && event.Type == "remove"
				case <-ctx.Done():
					t.Fatal("fixture provider never applied its placement")
				}
			}
			if seeded == existing {
				t.Fatal("installer state overrode Kitshn, or initial state was never sent")
			}
			_, seedErr := os.Stat(filepath.Join(dataDir, "initial-placement.json"))
			if test.unsupported && seedErr != nil || !test.unsupported && !errors.Is(seedErr, os.ErrNotExist) {
				t.Fatal("bootstrap file did not match conditional initialization outcome")
			}
			if !existing && !test.race && !test.unsupported {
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

func TestInvalidSharedRegistrationRetainsTheConnectionAndLastGoodPlacement(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte("synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer core.Close()
	_, text, _ := net.SplitHostPort(strings.TrimPrefix(core.URL, "http://"))
	port, _ := strconv.Atoi(text)
	machine, _ := json.Marshal(map[string]any{"enabled": true, "role": "publish", "proxyPort": port})
	recovered, _ := json.Marshal(map[string]any{"enabled": true, "role": "local", "proxyPort": port})
	t.Setenv("PROXY_TEST_SAVED_MACHINE", string(machine))
	t.Setenv("PROXY_TEST_SAVED_SHARED", `{"probeIntervalSeconds":1}`)
	t.Setenv("PROXY_TEST_RECOVERY_MACHINE", string(recovered))
	events := make(chan string, 20)
	notify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event struct{ Type string }
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		events <- event.Type
		w.WriteHeader(http.StatusNoContent)
	}))
	defer notify.Close()
	t.Setenv("PROXY_TEST_PROVIDER_NOTIFY", notify.URL)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(dataDir, executable)
	if err != nil {
		t.Fatal(err)
	}
	s.clientPath = filepath.Join(dataDir, "synthetic-client.json")
	s.listen = func(string, string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	defer s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.apply(ctx, placement.Parts{Machine: machine}, "test-machine-123", ""); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- s.connected(ctx) }()
	defer func() {
		cancel()
		if err := <-finished; err != nil {
			t.Error(err)
		}
	}()
	registers, published := 0, false
	for {
		select {
		case event := <-events:
			switch event {
			case "register":
				registers++
			case "upsert":
				published = true
			case "remove":
				if !published || registers != 1 {
					t.Fatal("bad shared state disconnected or lost the previous placement")
				}
				return
			}
		case <-ctx.Done():
			t.Fatal("provider did not recover from invalid shared state on the same connection")
		}
	}
}
