//go:build !windows

package kitshn

import (
	"context"
	"net"
	"time"
)

func dialPluginsSocket(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", path)
}
