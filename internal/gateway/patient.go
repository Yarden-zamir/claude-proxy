package gateway

import (
	"bytes"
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

// networkWaits is how long a request waits before each new try: a change of VPN takes DNS away for 2 to 15 seconds.
var networkWaits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}

// patient sends a request again only while it provably reached no provider: the core refused the connection, or the
// core says that it could not look up or connect to the provider. Everything else passes through untouched.
type patient struct {
	next  http.RoundTripper
	waits []time.Duration
}

// unreached matches Go's errors for a connection that never opened. The first group is the host of a failed lookup.
var unreached = regexp.MustCompile(`dial tcp:? (?:lookup ([A-Za-z0-9.-]+)(?: on [^ ]+)?: |[^ ]+: (?:connect: (?:network is unreachable|no route to host|network is down|can't assign requested address)|i/o timeout))`)

func notSent(err error) bool {
	var dial *net.OpError
	return errors.As(err, &dial) && dial.Op == "dial"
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
	for try := 0; ; try++ {
		attempt := request.Clone(request.Context())
		if body != nil {
			attempt.Body, attempt.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		response, err := p.next.RoundTrip(attempt)
		host, offline := "", err != nil && notSent(err)
		if err == nil {
			host, offline = unreachedHost(response)
		}
		if !offline {
			return response, err
		}
		if try == len(p.waits) {
			if err != nil {
				return nil, err
			}
			log.Print("the network stayed away; answered 503")
			return offlineResponse(response, host), nil
		}
		if response != nil {
			_ = response.Body.Close()
		}
		timer := time.NewTimer(p.waits[try])
		select {
		case <-request.Context().Done():
			timer.Stop()
			return nil, request.Context().Err()
		case <-timer.C:
		}
	}
}

// unreachedHost reads a 5xx answer of the core, and reports whether it says that no connection opened. The body of
// the response stays readable.
func unreachedHost(response *http.Response) (string, bool) {
	if response.StatusCode < 500 || response.Header.Get("Content-Encoding") != "" {
		return "", false
	}
	head, err := io.ReadAll(io.LimitReader(response.Body, maxErrorBody))
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), response.Body), response.Body}
	if err != nil {
		return "", false
	}
	match := unreached.FindSubmatch(head)
	if match == nil {
		return "", false
	}
	return string(match[1]), true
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
