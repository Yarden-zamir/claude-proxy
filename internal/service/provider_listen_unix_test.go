//go:build !windows

package service

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func listenFakePluginSocket(t *testing.T) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cp-")
	if err != nil {
		t.Fatal(err)
	}
	if len(dir)+len("/p.sock") >= 100 {
		_ = os.RemoveAll(dir)
		dir, err = os.MkdirTemp("/tmp", "cp-")
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "p.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	return ln, sockPath
}
