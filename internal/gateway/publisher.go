package gateway

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
)

type publisherAccess interface {
	Authorize(context.Context, http.Header) (kitshn.Grant, error)
	Watch(context.Context, kitshn.Grant, context.CancelFunc)
}

type Publisher struct {
	proxy   *Gateway
	access  publisherAccess
	keyFile string
}

func NewPublisher(config Config, keyFile string, access publisherAccess) (*Publisher, error) {
	if config.Mode != "guard" || access == nil || !filepath.IsAbs(keyFile) {
		return nil, errors.New("publishing needs Kitshn access and a local key file")
	}
	if _, err := ReadKey(keyFile); err != nil {
		return nil, err
	}
	proxy, err := newGateway(config)
	if err != nil {
		return nil, err
	}
	return &Publisher{proxy, access, keyFile}, nil
}

func (p *Publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !allowed(r) {
		http.NotFound(w, r)
		return
	}
	var (
		grant kitshn.Grant
		err   error
	)
	if len(r.Header.Values(kitshn.AttestHeader)) > 0 {
		if attester, ok := p.access.(attestedAccess); ok {
			var present bool
			grant, present, err = attester.AuthorizeAttested(r.Context(), r.Header)
			if !present && err == nil {
				err = kitshn.ErrAccessDenied
			}
		} else {
			err = kitshn.ErrAccessDenied
		}
	} else {
		grant, err = p.access.Authorize(r.Context(), r.Header)
	}
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, kitshn.ErrAccessDenied) {
			status = http.StatusForbidden
		}
		http.Error(w, "Proxy access unavailable", status)
		return
	}
	// Link health checks the authorized service. Router probes use /v1/models
	// separately, so a stopped core never counts as a healthy primary.
	if r.URL.Path == "/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	key, err := ReadKey(p.keyFile)
	if err != nil {
		http.Error(w, "Proxy unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go p.access.Watch(ctx, grant, cancel)
	request := r.Clone(ctx)
	grant.StripIdentity(request.Header)
	request.Header.Del("Authorization")
	request.Header.Set("X-Api-Key", key)
	p.proxy.ServeHTTP(w, request)
}
