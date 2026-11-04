package gateway

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTimedKeepsStreamingAndLogsWhereTheRequestWaited(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(io.Discard)
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		_, _ = io.WriteString(w, "one\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "two\n")
	})
	server := httptest.NewServer(Timed(handler, "publish"))
	res, err := http.Post(server.URL+"/v1/messages?beta=true", "application/json", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(res.Body)
	first, err := reader.ReadString('\n')
	if err != nil || first != "one\n" {
		t.Fatalf("the first chunk did not stream before the handler finished: %q, %v", first, err)
	}
	close(release)
	_, _ = io.Copy(io.Discard, reader)
	_ = res.Body.Close()
	server.Close() // Close waits for the handler, so its log line is written.

	line := logged.String()
	for _, want := range []string{"role=publish", "path=/v1/messages ", "status=200", "in_bytes=5"} {
		if !strings.Contains(line, want) {
			t.Fatalf("log line lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, "beta=true") || strings.Contains(line, "body_done=-") || strings.Contains(line, "first_byte=-") {
		t.Fatalf("log line leaks the query or misses a timing: %s", line)
	}
}
