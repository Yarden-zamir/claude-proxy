// Package gateway is the loopback door of the proxy. It checks the caller, forwards the model API of any provider to
// the local CLIProxyAPI, and waits out a short loss of the network.
package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

type attestedAccess interface {
	AuthorizeAttested(context.Context, http.Header) (kitshn.Grant, bool, error)
	Watch(context.Context, kitshn.Grant, context.CancelFunc)
}

type Gateway struct {
	config Config
	// OnlyClaude reports whether every account of the core is a Claude account. Copilot and Antigravity serve models
	// with the same names, and the core picks an account by the name alone.
	OnlyClaude func(context.Context) bool
	access     attestedAccess
	proxy      *httputil.ReverseProxy
}

// New builds the gateway. Without access, it refuses every caller that presents a kitshn attestation.
func New(c Config, access attestedAccess) (*Gateway, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if _, err := ReadKey(c.KeyFile); err != nil {
		return nil, err
	}
	target, _ := url.Parse(c.LocalURL) // Validate already checked this URL.
	return &Gateway{config: c, access: access, proxy: &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			stripUntrusted(r.Out.Header)
		},
		Transport: &patient{next: &http.Transport{
			Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns: 100, MaxIdleConnsPerHost: 100, IdleConnTimeout: 90 * time.Second,
		}, waits: networkWaits, reachable: reachable},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				return
			}
			// An error can include a URL or query: keep request data and credentials out of logs.
			log.Print("the local CLIProxyAPI is unavailable")
			message := "The local model proxy stopped during this request. Try again."
			if notSent(err) {
				message = "The local model proxy (CLIProxyAPI) is not running on this machine."
			}
			writeError(w, http.StatusBadGateway, message)
		},
	}}, nil
}

// writeError answers in a shape that Anthropic, OpenAI and Gemini clients all read.
func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(errorBody(status, message))
}

func errorBody(status int, message string) []byte {
	body, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{
		"type": "api_error", "code": status, "message": message,
	}})
	return body
}

func stripUntrusted(headers http.Header) {
	for name := range headers {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "cf-") || strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "forwarded" || lower == "x-real-ip" {
			delete(headers, name)
		}
	}
	headers.Del("Cookie")
	headers.Del(kitshn.AttestHeader)
	headers.Del(kitshn.AccountSlotHeader)
}

// allowed lets only model calls through, for every provider. The management API of the core stays closed.
func allowed(r *http.Request) bool {
	path := r.URL.Path
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return path == "/" || path == "/v1/models" || path == "/v1beta/models" || oneBelow(path, "/v1/models/") || oneBelow(path, "/v1beta/models/")
	case http.MethodPost:
		switch path {
		case "/v1/messages", "/v1/messages/count_tokens", "/v1/chat/completions", "/v1/completions", "/v1/responses", "/v1/responses/compact":
			return true
		}
		return oneBelow(path, "/v1beta/models/")
	}
	return false
}

func oneBelow(path, folder string) bool {
	name, found := strings.CutPrefix(path, folder)
	return found && name != "" && name != "." && name != ".." && !strings.Contains(name, "/")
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
	key, err := ReadKey(g.config.KeyFile)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "The model proxy cannot read its local key.")
		return
	}
	if len(r.Header.Values(kitshn.AttestHeader)) > 0 {
		grant, err := g.authorize(r)
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, kitshn.ErrAccessDenied) {
				status = http.StatusForbidden
			}
			writeError(w, status, "kitshn gives this caller no access to the model proxy.")
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go g.access.Watch(ctx, grant, cancel)
		r = r.Clone(ctx)
	} else if !validKey(key, r) {
		writeError(w, http.StatusUnauthorized, "The model proxy did not accept this key.")
		return
	}
	r.Header.Del("Authorization")
	r.Header.Set("X-Api-Key", key)
	g.proxy.ServeHTTP(w, r)
}

// authorize checks an attested caller. Its grant names the Claude slot, and the core picks an account by the model,
// so such a caller may use only Claude models, and only while no other provider can serve them.
func (g *Gateway) authorize(r *http.Request) (kitshn.Grant, error) {
	if g.access == nil || g.OnlyClaude == nil {
		return kitshn.Grant{}, errors.New("no kitshn access")
	}
	grant, present, err := g.access.AuthorizeAttested(r.Context(), r.Header)
	if err != nil {
		return kitshn.Grant{}, err
	}
	if !present {
		return kitshn.Grant{}, kitshn.ErrAccessDenied
	}
	if r.Method != http.MethodPost {
		return grant, nil
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/messages") {
		return kitshn.Grant{}, kitshn.ErrAccessDenied
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReplay+1))
	if err != nil || len(body) > maxReplay {
		return kitshn.Grant{}, kitshn.ErrAccessDenied
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	if !claudeModel(body) || !g.OnlyClaude(r.Context()) {
		return kitshn.Grant{}, kitshn.ErrAccessDenied
	}
	return grant, nil
}

// claudeModel reports whether every top-level `model` of body is a Claude model. Two parsers can disagree about a
// repeated key, so one other model anywhere refuses the call.
func claudeModel(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	found := false
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
		if text, ok := name.(string); !ok || !strings.EqualFold(text, "model") {
			continue
		}
		var model string
		if json.Unmarshal(value, &model) != nil || !strings.HasPrefix(model, "claude-") {
			return false
		}
		found = true
	}
	return found
}
