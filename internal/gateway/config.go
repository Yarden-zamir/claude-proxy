package gateway

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Config contains no credentials. KeyFile points to a private file on this machine.
type Config struct {
	Listen   string
	LocalURL string
	KeyFile  string
}

func (c Config) Validate() error {
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || port == "" {
		return errors.New("listen must be a loopback IP and port")
	}
	target, err := url.Parse(c.LocalURL)
	if err != nil || target.Scheme != "http" || target.User != nil || target.Port() == "" ||
		target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return errors.New("the core address must be an http loopback origin with a port")
	}
	if ip := net.ParseIP(target.Hostname()); ip == nil || !ip.IsLoopback() {
		return errors.New("the core address must use a loopback IP")
	}
	if !filepath.IsAbs(c.KeyFile) {
		return errors.New("the key file must be an absolute path")
	}
	return nil
}

// ReadKey reads the private client key that callers present to the local proxy.
func ReadKey(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open key file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("key file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("key file must not be readable by other users")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 {
		return "", errors.New("key file cannot be read or is too large")
	}
	key := strings.TrimSpace(string(data))
	if key == "" || strings.ContainsAny(key, "\r\n\x00") {
		return "", errors.New("key file must contain one nonempty key")
	}
	return key, nil
}
