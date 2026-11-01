package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestWindowsUsesTheLinkPipeFromRegistration(t *testing.T) {
	base := testPipeName(t)
	startLink := func(path, name string) *http.Server {
		t.Helper()
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Api-Key") != "" || r.Header.Get("Authorization") != "" {
				t.Error("local proxy key escaped to the Kitshn link")
			}
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = io.WriteString(w, name)
		}), ReadHeaderTimeout: time.Second}
		listener := listenPipe(t, path)
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close() })
		return server
	}
	firstPath := base + "-link-0000000000000001"
	first := startLink(firstPath, "first")
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fallback") }))
	defer local.Close()
	makeRouter := func(path string) (*Gateway, *httptest.Server) {
		t.Helper()
		g, err := New(Config{Mode: "router", Listen: "127.0.0.1:0", LocalURL: local.URL, KeyFile: keyFile(t), LinkSocket: path, PreferredMachine: "publisher-123"})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(g)
		t.Cleanup(server.Close)
		return g, server
	}
	g, router := makeRouter(firstPath)
	check := func(server *httptest.Server, want string) {
		t.Helper()
		res := request(t, &http.Client{Timeout: 5 * time.Second}, server.URL, "/v1/messages", syntheticKey)
		defer res.Body.Close()
		got, _ := io.ReadAll(res.Body)
		if string(got) != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	g.Probe(context.Background())
	check(router, "first")
	_ = first.Close()
	check(router, "fallback")
	// A reconnect supplies another linkSocket in register; no status RPC is involved.
	secondPath := base + "-link-0000000000000002"
	startLink(secondPath, "second")
	next, nextRouter := makeRouter(secondPath)
	next.Probe(context.Background())
	check(nextRouter, "second")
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
