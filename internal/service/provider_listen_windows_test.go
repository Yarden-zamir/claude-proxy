//go:build windows

package service

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"testing"

	"github.com/Microsoft/go-winio"
)

func listenFakePluginSocket(t *testing.T) (net.Listener, string) {
	t.Helper()
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	pipePath := `\\.\pipe\claude-proxy-test-` + hex.EncodeToString(buf[:])
	ln, err := winio.ListenPipe(pipePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ln, pipePath
}
