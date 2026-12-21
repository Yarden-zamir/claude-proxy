package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

type attestedAccess interface {
	AuthorizeAttested(context.Context, http.Header) (kitshn.Grant, bool, error)
	Watch(context.Context, kitshn.Grant, context.CancelFunc)
}

// Gateway never retries a request on another upstream once it may have left this machine.
type Gateway struct {
	config        Config
	access        attestedAccess
	local         *httputil.ReverseProxy
	primary       *httputil.ReverseProxy
	primaryClient *http.Client
	primaryURL    string
	healthMu      sync.Mutex
	healthVersion uint64
	healthy       bool
}

func New(c Config) (*Gateway, error) {
	return NewWithAccess(c, nil)
}

// NewWithAccess builds a router Gateway that also accepts local callers presenting an
// audience-bound kitshn attestation (`X-Kitshn-Attest`, verified against `accounts.use.<slotId>`).
func NewWithAccess(c Config, access attestedAccess) (*Gateway, error) {
	if c.Mode == "guard" {
		return nil, errors.New("publishing requires the Kitshn provider guard")
	}
	g, err := newGateway(c)
	if err != nil {
		return nil, err
	}
	g.access = access
	return g, nil
}

func newGateway(c Config) (*Gateway, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	g := &Gateway{config: c}
	local, _ := url.Parse(c.LocalURL) // Validate already checked this URL.
	transport := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns: 100, IdleConnTimeout: 90 * time.Second,
	}
	g.local = makeProxy(local, transport, nil)
	if c.Mode == "router" {
		if _, err := ReadKey(c.KeyFile); err != nil {
			return nil, err
		}
	}
	if c.LinkSocket != "" {
		cardID := c.CardID
		if cardID == "" {
			cardID = "claude-proxy-" + c.PreferredMachine
		}
		primary := &url.URL{Scheme: "http", Host: "link", Path: "/" + cardID}
		linkTransport := &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true, // Avoid transport-level retries on a reused connection.
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialKitshn(ctx, c)
			},
		}
		g.primaryURL = primary.String() + "/v1/models"
		g.primaryClient = &http.Client{
			Transport: linkTransport,
			Timeout:   3 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		g.primary = makeProxy(primary, linkTransport, g.markPrimaryFailed)
		rewrite := g.primary.Rewrite
		g.primary.Rewrite = func(request *httputil.ProxyRequest) {
			rewrite(request)
			request.Out.Header.Del("Authorization")
			request.Out.Header.Del("X-Api-Key")
		}
	}
	return g, nil
}

func makeProxy(target *url.URL, transport http.RoundTripper, failed func()) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			stripUntrusted(r.Out.Header)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(response *http.Response) error {
			if failed != nil && (response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusBadGateway || response.StatusCode == http.StatusServiceUnavailable) {
				failed()
			}
			cookies := response.Header.Values("Set-Cookie")
			response.Header.Del("Set-Cookie")
			for _, cookie := range cookies {
				name, _, _ := strings.Cut(strings.TrimSpace(cookie), "=")
				if !strings.EqualFold(strings.TrimSpace(name), "CF_Authorization") {
					response.Header.Add("Set-Cookie", cookie)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			if r.Context().Err() != nil {
				return
			}
			if failed != nil {
				failed()
			}
			// An error can include a URL or query: keep request data and credentials out of logs.
			log.Print("proxy upstream unavailable")
			http.Error(w, "Proxy unavailable", http.StatusBadGateway)
		},
	}
}

func stripUntrusted(headers http.Header) {
	for name := range headers {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "cf-") || strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "forwarded" || lower == "x-real-ip" || lower == "cf-connecting-ip" {
			delete(headers, name)
		}
	}
	headers.Del("Cookie")
	headers.Del(kitshn.AttestHeader)
	headers.Del(kitshn.AccountSlotHeader)
}

func allowed(r *http.Request) bool {
	path := r.URL.Path
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	model := strings.TrimPrefix(path, "/v1/models/")
	modelDetail := strings.HasPrefix(path, "/v1/models/") && model != "" && model != "." && model != ".." && !strings.Contains(model, "/")
	return (read && (path == "/" || path == "/v1/models" || modelDetail)) ||
		(r.Method == http.MethodPost && (path == "/v1/messages" || path == "/v1/messages/count_tokens"))
}

// validKey accepts the key in x-api-key or, when x-api-key is absent, as a bearer token.
// With x-api-key present, the bearer is the caller's own claude.ai login and is ignored;
// ServeHTTP removes it before the request goes upstream.
func validKey(expected string, r *http.Request) bool {
	keys := r.Header.Values("X-Api-Key")
	if len(keys) > 1 {
		return false
	}
	var key string
	if len(keys) == 1 {
		key = keys[0]
	} else {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return false
		}
		key = token
	}
	if key == "" {
		return false
	}
	want, got := sha256.Sum256([]byte(expected)), sha256.Sum256([]byte(key))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		http.NotFound(w, r)
		return
	}
	if g.config.Mode == "router" {
		key, err := ReadKey(g.config.KeyFile)
		if err != nil {
			http.Error(w, "Proxy authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		if len(r.Header.Values(kitshn.AttestHeader)) > 0 {
			if g.access == nil {
				http.Error(w, "Proxy access unavailable", http.StatusServiceUnavailable)
				return
			}
			grant, present, err := g.access.AuthorizeAttested(r.Context(), r.Header)
			if !present && err == nil {
				err = kitshn.ErrAccessDenied
			}
			if err != nil {
				status := http.StatusServiceUnavailable
				if errors.Is(err, kitshn.ErrAccessDenied) {
					status = http.StatusForbidden
				}
				http.Error(w, "Proxy access unavailable", status)
				return
			}
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			go g.access.Watch(ctx, grant, cancel)
			r = r.Clone(ctx)
			grant.StripIdentity(r.Header)
			// A grant on this machine's card never authorizes spending a peer's pool.
			r.Header.Del("Authorization")
			r.Header.Set("X-Api-Key", key)
			g.local.ServeHTTP(w, r)
			return
		}
		if !validKey(key, r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		r.Header.Del("Authorization")
		r.Header.Set("X-Api-Key", key)
	}
	if g.primary != nil && g.primaryHealthy() {
		defer func() {
			if problem := recover(); problem != nil {
				// ReverseProxy aborts the handler after a response stream fails. It cannot retry the
				// response, but a later request can use the fallback. A cancelled caller is not a
				// reason to mark the primary unhealthy.
				if r.Context().Err() == nil {
					g.markPrimaryFailed()
				}
				panic(problem)
			}
		}()
		// Establish and verify the local link before handing it any request bytes. Only this failure is known
		// to be safe to send to the local proxy; after it opens, an error may mean the remote request ran.
		conn, err := dialKitshn(r.Context(), g.config)
		if err != nil {
			if r.Context().Err() == nil {
				g.markPrimaryFailed()
				g.local.ServeHTTP(w, r)
			}
			return
		}
		defer conn.Close()
		var claimed atomic.Bool
		transport := &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				if !claimed.CompareAndSwap(false, true) {
					return nil, errors.New("the checked Kitshn connection was already used")
				}
				return conn, nil
			},
		}
		defer transport.CloseIdleConnections()
		proxy := *g.primary
		proxy.Transport = transport
		proxy.ServeHTTP(w, r)
		return
	}
	g.local.ServeHTTP(w, r)
}

// Probe checks the full Kitshn path before selecting it for future requests.
func (g *Gateway) Probe(ctx context.Context) {
	if g.primaryClient == nil {
		return
	}
	// A probe begun before a request fails must not mark the failed connection healthy when it finishes late.
	g.healthMu.Lock()
	g.healthVersion++
	version := g.healthVersion
	g.healthMu.Unlock()
	finish := func(healthy bool) {
		g.healthMu.Lock()
		defer g.healthMu.Unlock()
		if g.healthVersion == version {
			g.healthy = healthy
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.primaryURL, nil)
	if err != nil {
		finish(false)
		return
	}
	req.Header.Set("Kitshn-Audit-Name", "proxy-probe")
	res, err := g.primaryClient.Do(req)
	if err != nil {
		finish(false)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	_ = res.Body.Close()
	finish(res.StatusCode >= 200 && res.StatusCode < 300)
}

func (g *Gateway) markPrimaryFailed() {
	g.healthMu.Lock()
	defer g.healthMu.Unlock()
	g.healthVersion++
	g.healthy = false
}

func (g *Gateway) primaryHealthy() bool {
	g.healthMu.Lock()
	defer g.healthMu.Unlock()
	return g.healthy
}

// RunProbes returns when ctx is cancelled; it never records response bodies or credentials.
func (g *Gateway) RunProbes(ctx context.Context) {
	if g.primaryClient == nil {
		return
	}
	g.Probe(ctx)
	ticker := time.NewTicker(g.config.probeInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.Probe(ctx)
		}
	}
}
