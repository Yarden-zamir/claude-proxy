// Package coreconfig reads non-secret settings from an existing local pool.
package coreconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	portPattern    = regexp.MustCompile(`(?m)^\s*port:\s*([0-9]+)\s*(?:#.*)?$`)
	authDirPattern = regexp.MustCompile(`(?m)^[ \t]*auth-dir:[ \t]*(.*)$`)
)

func Port(data []byte) int {
	var config struct{ Port int }
	if json.Unmarshal(data, &config) == nil && config.Port != 0 {
		return config.Port
	}
	match := portPattern.FindSubmatch(data)
	if len(match) == 2 {
		port, _ := strconv.Atoi(string(match[1]))
		return port
	}
	return 0
}

// AuthDir resolves CLIProxyAPI's auth directory from config.yaml/json, defaulting to `<dataDir>/auth`.
func AuthDir(data []byte, dataDir string) string {
	raw := ""
	var cfg struct {
		AuthDir string `json:"auth-dir"`
		OAuth   struct {
			AuthDir string `json:"auth-dir"`
		} `json:"oauth"`
	}
	if json.Unmarshal(data, &cfg) == nil {
		if cfg.OAuth.AuthDir != "" {
			raw = cfg.OAuth.AuthDir
		} else if cfg.AuthDir != "" {
			raw = cfg.AuthDir
		}
	}
	if raw == "" {
		if match := authDirPattern.FindSubmatch(data); len(match) == 2 {
			raw = unquoteYAMLValue(string(match[1]))
		}
	}
	if raw == "" {
		return filepath.Join(dataDir, "auth")
	}
	if raw == "~" || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if raw == "~" {
				raw = home
			} else {
				raw = filepath.Join(home, raw[2:])
			}
		}
	}
	if !filepath.IsAbs(raw) {
		raw = filepath.Join(dataDir, raw)
	}
	return filepath.Clean(raw)
}

func unquoteYAMLValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' {
		if end := strings.LastIndexByte(value, '"'); end > 0 {
			if decoded, err := strconv.Unquote(value[:end+1]); err == nil {
				return decoded
			}
			return value[1:end]
		}
	}
	if len(value) >= 2 && value[0] == '\'' {
		if end := strings.IndexByte(value[1:], '\''); end >= 0 {
			return strings.TrimSpace(value[1 : 1+end])
		}
	}
	if strings.HasPrefix(value, "#") {
		return ""
	}
	if comment := strings.Index(value, " #"); comment >= 0 {
		value = value[:comment]
	}
	return strings.TrimSpace(value)
}
