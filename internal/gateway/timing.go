package gateway

import (
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

// Timed logs one line per request so a slow request shows where it waited: while the body arrived, before the
// first response byte, or while streaming. It logs the path only: no query, body, key or identity header.
func Timed(next http.Handler, role string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		body := &timedBody{ReadCloser: r.Body, start: start}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = body
		}
		writer := &timedWriter{ResponseWriter: w, start: start}
		defer func() {
			bytes, bodyDone := body.result()
			status, firstByte := writer.result()
			log.Printf("proxy request: role=%s method=%s path=%s status=%d in_bytes=%d body_done=%s first_byte=%s total=%s",
				role, r.Method, r.URL.Path, status, bytes, seconds(bodyDone), seconds(firstByte), seconds(time.Since(start)))
		}()
		next.ServeHTTP(writer, r)
	})
}

// seconds prints "-" for an event that did not happen, such as a body never read to its end.
func seconds(d time.Duration) string {
	if d < 0 {
		return "-"
	}
	return d.Truncate(100 * time.Millisecond).String()
}

type timedBody struct {
	io.ReadCloser
	start time.Time
	mu    sync.Mutex
	bytes int64
	done  time.Duration
	ended bool
}

func (b *timedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	b.bytes += int64(n)
	if err == io.EOF && !b.ended {
		b.ended, b.done = true, time.Since(b.start)
	}
	b.mu.Unlock()
	return n, err
}

func (b *timedBody) result() (int64, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ended {
		return b.bytes, -1
	}
	return b.bytes, b.done
}

type timedWriter struct {
	http.ResponseWriter
	start     time.Time
	mu        sync.Mutex
	status    int
	firstByte time.Duration
}

func (w *timedWriter) mark(status int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status == 0 {
		w.status, w.firstByte = status, time.Since(w.start)
	}
}

func (w *timedWriter) WriteHeader(status int) {
	w.mark(status)
	w.ResponseWriter.WriteHeader(status)
}

func (w *timedWriter) Write(p []byte) (int, error) {
	w.mark(http.StatusOK)
	return w.ResponseWriter.Write(p)
}

// Flush keeps streamed responses streaming; ReverseProxy flushes through http.ResponseController.
func (w *timedWriter) Flush() {
	w.mark(http.StatusOK)
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *timedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *timedWriter) result() (int, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status == 0 {
		return 0, -1
	}
	return w.status, w.firstByte
}
