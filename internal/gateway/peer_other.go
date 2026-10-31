//go:build !linux && !darwin && !windows

package gateway

import (
	"context"
	"errors"
	"net"
)

func dialKitshn(_ context.Context, _ Config) (net.Conn, error) {
	return nil, errors.New("Kitshn socket peer verification is not implemented on this platform")
}
