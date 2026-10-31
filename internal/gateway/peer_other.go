//go:build !linux && !darwin

package gateway

import (
	"context"
	"errors"
	"net"
)

func dialKitshn(_ context.Context, _ string, _ uint32) (net.Conn, error) {
	return nil, errors.New("Kitshn socket peer verification is not implemented on this platform")
}
