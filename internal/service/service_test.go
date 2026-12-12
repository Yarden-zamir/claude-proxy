package service

import (
	"context"
	"encoding/json"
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

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/placement"
)

func TestPlacementSurvivesReconnectAndInvalidStateCannotReplaceIt(t *testing.T) {
	dataDir := t.TempDir()
	const key = "synthetic-client-key"
	if err := os.WriteFile(filepath.Join(dataDir, "client-key"), []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != key {
			t.Error("local fallback lost its local authentication")
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "local")
	}))
	defer core.Close()
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(core.URL, "http://"))
	port, _ := strconv.Atoi(portText)
	seed, _ := json.Marshal(map[string]any{"enabled": true, "role": "client", "preferredMachine": "publisher-123", "proxyPort": port})
	parts := placement.Parts{Machine: seed}
	makeService := func() *Service {
		t.Helper()
		s, err := New(dataDir, filepath.Join(dataDir, "kitshn"))
		if err != nil {
			t.Fatal(err)
		}
		// Exercise real HTTP without touching the owner's loopback proxy ports.
		s.clientPath = filepath.Join(dataDir, "test-client", "settings.json")
		s.listen = func(_, _ string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
		t.Cleanup(s.stop)
		return s
	}
	s := makeService()
	if err := s.apply(context.Background(), parts, "client-456", ""); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	check := func(s *Service) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "http://"+s.listener.Addr().String()+"/v1/messages", strings.NewReader("synthetic-prompt"))
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || string(body) != "local" {
			t.Fatalf("fallback unavailable: %d %q", res.StatusCode, body)
		}
	}
	check(s)
	if err := s.apply(context.Background(), placement.Parts{Shared: json.RawMessage(`{"role":"publish"}`)}, "client-456", ""); err == nil {
		t.Fatal("shared placement replaced a working machine assignment")
	}
	check(s)
	data, err := os.ReadFile(filepath.Join(dataDir, "placement-cache.json"))
	if err != nil || strings.Contains(string(data), key) {
		t.Fatal("cache unavailable or contains an application key")
	}
	var cache cachedPlacement
	if err := json.Unmarshal(data, &cache); err != nil {
		t.Fatal(err)
	}
	s.stop()
	restarted := makeService()
	if restarted.instance != s.instance {
		t.Fatal("a restart changed the provider instance")
	}
	if err := restarted.apply(context.Background(), cache.Parts, cache.MachineID, ""); err != nil {
		t.Fatal(err)
	}
	check(restarted)
	address := restarted.listener.Addr().String()
	// An unwritable availability cache must not prevent a live disable.
	cachePath := filepath.Join(dataDir, "placement-cache.json")
	if err := os.Remove(cachePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cachePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := restarted.apply(context.Background(), placement.Parts{}, "client-456", ""); err != nil {
		t.Fatal(err)
	}
	settingsData, err := os.ReadFile(restarted.clientPath)
	var clientSettings struct{ Env map[string]string }
	if err != nil || json.Unmarshal(settingsData, &clientSettings) != nil || clientSettings.Env["ANTHROPIC_BASE_URL"] != core.URL {
		t.Fatal("disabled placement did not restore the independently supervised local core")
	}
	if res, err := client.Get("http://" + address + "/"); err == nil {
		_ = res.Body.Close()
		t.Fatal("disabled assignment left a listener running")
	}
}

func TestPeerCardIDFindsAV3PeerByCapability(t *testing.T) {
	s := &Service{peers: []kitshn.Peer{
		{CardID: "11111111-0000-4000-8000-000000000000", MachineID: "vps", Capabilities: []string{"external:t3"}},
		{CardID: "8be8e13b-0000-4000-8000-000000000000", MachineID: "vps", Capabilities: []string{"actions", kitshn.Capability}},
		{CardID: "claude-proxy-mac", MachineID: "mac"},
	}}
	for machine, want := range map[string]string{
		"vps":   "8be8e13b-0000-4000-8000-000000000000",
		"mac":   "",
		"other": "",
	} {
		if got := s.peerCardID(machine); got != want {
			t.Errorf("peerCardID(%q) = %q, want %q", machine, got, want)
		}
	}
}

func TestLoadCardIDRefusesAnInvalidFile(t *testing.T) {
	dataDir := t.TempDir()
	if got, err := loadCardID(dataDir); got != "" || err != nil {
		t.Fatalf("missing file: %q, %v", got, err)
	}
	for content, valid := range map[string]bool{"8be8e13b-0000-4000-8000-000000000000\n": true, "\n": false, "../x": false} {
		if err := os.WriteFile(filepath.Join(dataDir, cardIDFile), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadCardID(dataDir); (err == nil) != valid {
			t.Errorf("loadCardID(%q) error %v, want valid %v", content, err, valid)
		}
	}
}
