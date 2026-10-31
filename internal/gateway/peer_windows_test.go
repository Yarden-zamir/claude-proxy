package gateway

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func testPipeName(t *testing.T) string {
	t.Helper()
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	return `\\.\pipe\kitshn-gateway-test-` + hex.EncodeToString(id[:])
}

func listenPipe(t *testing.T, path string) net.Listener {
	t.Helper()
	listener, err := winio.ListenPipe(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func TestWindowsDiscoversLinkAgainAfterDaemonRestart(t *testing.T) {
	controlPath := testPipeName(t)
	control := listenPipe(t, controlPath)
	var current atomic.Value
	current.Store(controlPath + "-link-0000000000000001")
	go func() {
		for {
			conn, err := control.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var request struct{ ID, Type string }
				if json.NewDecoder(bufio.NewReader(conn)).Decode(&request) != nil || request.ID != "1" || request.Type != "status" {
					return
				}
				_ = json.NewEncoder(conn).Encode(map[string]any{"id": "1", "type": "status", "status": map[string]any{"linkSocket": current.Load()}})
			}()
		}
	}()
	startLink := func(path, name string) *http.Server {
		t.Helper()
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Api-Key") != syntheticKey {
				t.Error("link did not receive the application key")
			}
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = io.WriteString(w, name)
		}), ReadHeaderTimeout: time.Second}
		listener := listenPipe(t, path)
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close() })
		return server
	}
	first := startLink(current.Load().(string), "first")
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fallback") }))
	defer local.Close()
	g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), KitshnControlPipe: controlPath, CardID: "live-mac-proxy"})
	if err != nil {
		t.Fatal(err)
	}
	g.primary.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		t.Logf("synthetic upstream error: %v", err)
		g.markPrimaryFailed()
		http.Error(w, "Proxy unavailable", http.StatusBadGateway)
	}
	router := httptest.NewServer(g)
	defer router.Close()
	check := func(want string) {
		t.Helper()
		g.Probe(context.Background())
		res := request(t, &http.Client{Timeout: 5 * time.Second}, router.URL, "/v1/messages", syntheticKey)
		defer res.Body.Close()
		got, _ := io.ReadAll(res.Body)
		if string(got) != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	check("first")
	_ = first.Close()
	// A vanished pipe fails before any request is sent, so this request can safely use the fallback.
	res := request(t, &http.Client{Timeout: 5 * time.Second}, router.URL, "/v1/messages", syntheticKey)
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "fallback" || g.primaryHealthy() {
		t.Fatalf("lost link: got %q, healthy %v", body, g.primaryHealthy())
	}
	current.Store(`\\.\pipe\other-server-link-0000000000000002`)
	check("fallback") // A status response cannot make the router contact an unrelated pipe.
	second := controlPath + "-link-0000000000000002"
	startLink(second, "second")
	current.Store(second)
	check("second")
}

func TestWindowsRejectsWrongPipeOwnerBeforeSendingData(t *testing.T) {
	path := testPipeName(t)
	listener := listenPipe(t, path)
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- "accept failed"
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		data, _ := io.ReadAll(conn)
		received <- string(data)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := windows.StringToSid("S-1-0-0")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyWindowsPipePeer(conn, wrong); err == nil {
		t.Fatal("accepted a server with a different SID")
	}
	_ = conn.Close()
	if got := <-received; strings.TrimSpace(got) != "" {
		t.Fatalf("sent data before checking the pipe owner: %q", got)
	}
}
