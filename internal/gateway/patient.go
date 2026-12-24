package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

// maxReplay is the largest request that the gateway keeps to send again. A larger one goes through once.
const maxReplay = 64 << 20

const maxErrorBody = 64 << 10

// networkWaits is how long a request waits before each new look: a change of VPN takes DNS away for 2 to 15 seconds.
var networkWaits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}

// patient waits out two short outages.
//
// While the core refuses the connection, nothing was sent, so it tries again until the core is back.
//
// When the core answers that it could not connect to the provider, only the last of the tries that the core makes
// itself is known to have failed that way. So the request goes out a second time only, and only once this machine
// reaches the provider again.
type patient struct {
	next  http.RoundTripper
	waits []time.Duration
	// reachable reports whether a connection to host, or to address when host is empty, works again.
	reachable func(ctx context.Context, host, address string) bool
}

// unreached matches Go's errors for a connection that never opened: a failed lookup of a host, or no route to an
// address.
var unreached = regexp.MustCompile(`dial tcp:? (?:lookup ([A-Za-z0-9.-]+)(?: on [^ ]+)?: |([^ ]+:443): (?:connect: (?:network is unreachable|no route to host|network is down|can't assign requested address)|i/o timeout))`)

// reachable is a variable so that tests need no network.
var reachable = func(ctx context.Context, host, address string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if host != "" {
		address = net.JoinHostPort(host, "443") // A lookup can work before the route does.
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func notSent(err error) bool {
	var dial *net.OpError
	return errors.As(err, &dial) && dial.Op == "dial"
}

func pause(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (p *patient) RoundTrip(request *http.Request) (*http.Response, error) {
	var body []byte
	if request.Body != nil && request.Body != http.NoBody {
		head, err := io.ReadAll(io.LimitReader(request.Body, maxReplay+1))
		if err != nil {
			return nil, err
		}
		if len(head) > maxReplay {
			large := request.Clone(request.Context())
			large.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(head), request.Body), request.Body}
			return p.next.RoundTrip(large)
		}
		_ = request.Body.Close()
		body = head
	}
	send := func() (*http.Response, error) {
		attempt := request.Clone(request.Context())
		if body != nil {
			attempt.Body, attempt.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		return p.next.RoundTrip(attempt)
	}
	ctx := request.Context()
	response, err := send()
	waits := p.waits
	for ; err != nil && notSent(err) && len(waits) > 0; waits = waits[1:] {
		if cancelled := pause(ctx, waits[0]); cancelled != nil {
			return nil, cancelled
		}
		response, err = send()
	}
	if err != nil {
		return nil, err
	}
	host, address, offline := unreachedHost(response)
	if !offline {
		return response, nil
	}
	for ; len(waits) > 0; waits = waits[1:] {
		if cancelled := pause(ctx, waits[0]); cancelled != nil {
			_ = response.Body.Close()
			return nil, cancelled
		}
		if !p.reachable(ctx, host, address) {
			continue
		}
		_ = response.Body.Close()
		if response, err = send(); err != nil {
			return nil, err
		}
		if host, _, offline = unreachedHost(response); !offline {
			return response, nil
		}
		break
	}
	log.Print("the network stayed away; answered 503")
	return offlineResponse(response, host), nil
}

// unreachedHost reads a 5xx answer of the core, and reports whether it says that no connection opened. The body of
// the response stays readable.
func unreachedHost(response *http.Response) (host, address string, offline bool) {
	if response.StatusCode < 500 || response.Header.Get("Content-Encoding") != "" {
		return "", "", false
	}
	head, err := io.ReadAll(io.LimitReader(response.Body, maxErrorBody))
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), response.Body), response.Body}
	if err != nil {
		return "", "", false
	}
	match := unreached.FindSubmatch(head)
	if match == nil {
		return "", "", false
	}
	return string(match[1]), string(match[2]), true
}

func offlineResponse(response *http.Response, host string) *http.Response {
	_ = response.Body.Close()
	message := "This machine has no route to the model provider. Check the network or VPN, then try again."
	if host != "" {
		message = "This machine cannot look up " + host + ". Check the network or VPN, then try again."
	}
	body := errorBody(http.StatusServiceUnavailable, message)
	answer := *response
	answer.StatusCode, answer.Status = http.StatusServiceUnavailable, "503 Service Unavailable"
	answer.Header = http.Header{
		"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(body))}, "Retry-After": {"5"},
	}
	answer.Body, answer.ContentLength, answer.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	return &answer
}
