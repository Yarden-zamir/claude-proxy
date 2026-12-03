package kitshn

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// DefaultPluginsSocket returns the kitshn daemon v3 plugin socket path for this OS,
// honoring KITSHN_PLUGINS_SOCKET when set.
func DefaultPluginsSocket() (string, error) {
	if env := os.Getenv("KITSHN_PLUGINS_SOCKET"); env != "" {
		return env, nil
	}
	if runtime.GOOS == "windows" {
		return `\\.\pipe\kitshn-plugins`, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("cannot locate user home for kitshn plugins.sock")
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "kitshn", "plugins.sock"), nil
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(data, "kitshn", "plugins.sock"), nil
}
