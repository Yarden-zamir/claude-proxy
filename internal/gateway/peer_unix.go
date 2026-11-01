//go:build linux || darwin

package gateway

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Verify the connected process before any application credentials are written to the local socket.
func dialKitshn(ctx context.Context, config Config) (net.Conn, error) {
	expected, folder, folderUID, err := expectedLinkUID(config.LinkSocket, os.Getenv("KITSHN_DAEMON_UID"), uint32(os.Getuid()))
	if err != nil {
		return nil, err
	}
	if folder != "" {
		if err := trustedLinkFolder(folder, folderUID); err != nil {
			return nil, err
		}
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", config.LinkSocket)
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

// Same precedence as Kitshn's expectedDaemonUid (K-701), applied to the
// registered HTTP link. Folder names alone never establish trust.
func expectedLinkUID(socket, given string, own uint32) (uint32, string, uint32, error) {
	expected := own
	var folder string
	var folderUID uint32
	parent := filepath.Dir(socket)
	var named string
	if filepath.Dir(parent) == "/tmp" && strings.HasPrefix(filepath.Base(parent), "kitshn-") {
		named = strings.TrimPrefix(filepath.Base(parent), "kitshn-")
		folder = parent
	} else if strings.HasPrefix(socket, "/run/user/") {
		parts := strings.Split(strings.TrimPrefix(socket, "/run/user/"), "/")
		if len(parts) == 3 && parts[1] == "kitshn" && parts[2] == "link.sock" {
			named, folder = parts[0], parent
		}
	}
	if folder != "" {
		uid, err := decimalUID(named)
		if err != nil {
			return 0, "", 0, err
		}
		expected, folderUID = uid, uid
	}
	if given != "" {
		uid, err := decimalUID(given)
		if err != nil {
			return 0, "", 0, errors.New("KITSHN_DAEMON_UID must be a decimal user ID")
		}
		expected = uid
	}
	return expected, folder, folderUID, nil
}

func decimalUID(value string) (uint32, error) {
	if value == "" || strings.IndexFunc(value, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
		return 0, errors.New("invalid daemon user ID")
	}
	uid, err := strconv.ParseUint(value, 10, 32)
	return uint32(uid), err
}

func trustedLinkFolder(path string, expected uint32) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return errors.New("Kitshn link folder is not a protected real directory")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != expected {
		return errors.New("Kitshn link folder has the wrong owner")
	}
	return nil
}
