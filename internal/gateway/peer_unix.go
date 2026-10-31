//go:build linux || darwin

package gateway

import (
	"context"
	"errors"
	"net"
	"time"
)

// Verify the connected process before any application credentials are written to the local socket.
func dialKitshn(ctx context.Context, path string, expected uint32) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("Kitshn connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var uid uint32
	var peerErr error
	if err = raw.Control(func(fd uintptr) { uid, peerErr = socketPeerUID(int(fd)) }); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if peerErr != nil || uid != expected {
		_ = conn.Close()
		return nil, errors.New("Kitshn socket peer is not the expected user")
	}
	return conn, nil
}
