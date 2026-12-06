package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// Config contains no credentials. KeyFile points to a private file on this machine.
type Config struct {
	Mode                 string `json:"mode"`
	Listen               string `json:"listen"`
	LocalURL             string `json:"local_url"`
	KeyFile              string `json:"key_file,omitempty"`
	LinkSocket           string `json:"link_socket,omitempty"`
	PreferredMachine     string `json:"preferred_machine,omitempty"`
	CardID               string `json:"card_id,omitempty"`
	ProbeIntervalSeconds int    `json:"probe_interval_seconds,omitempty"`
}

var machineIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)
var cardIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var linkPipeSuffixPattern = regexp.MustCompile(`(?i)-link(-[0-9a-f]{16})?$`)

func ReadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 32*1024 {
		return Config{}, errors.New("configuration must be a regular file of at most 32 KiB")
	}
	decoder := json.NewDecoder(io.LimitReader(f, 32*1024))
	decoder.DisallowUnknownFields()
	var c Config
	if err := decoder.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("configuration must contain one JSON object")
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.Mode != "router" && c.Mode != "guard" {
		return errors.New("mode must be router or guard")
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || port == "" {
		return errors.New("listen must be a loopback IP and port")
	}
	target, err := url.Parse(c.LocalURL)
	if err != nil || target.Scheme != "http" || target.User != nil || target.Hostname() == "" || target.Port() == "" ||
		target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return errors.New("local_url must be an http loopback origin with a port")
	}
	ip := net.ParseIP(target.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return errors.New("local_url must use a loopback IP")
	}
	if c.Mode == "guard" {
		if c.KeyFile != "" || c.LinkSocket != "" || c.PreferredMachine != "" || c.CardID != "" || c.ProbeIntervalSeconds != 0 {
			return errors.New("router options cannot be set on a guard")
		}
		return nil
	}
	if !filepath.IsAbs(c.KeyFile) {
		return errors.New("router key_file must be an absolute path")
	}
	if c.LinkSocket != "" || c.PreferredMachine != "" || c.CardID != "" {
		if c.CardID != "" && !cardIDPattern.MatchString(c.CardID) {
			return errors.New("card_id must be a valid Kitshn card ID")
		}
		if c.PreferredMachine != "" && !machineIDPattern.MatchString(c.PreferredMachine) {
			return errors.New("preferred_machine must be a Kitshn machine ID")
		}
		if c.CardID == "" && c.PreferredMachine == "" {
			return errors.New("routing needs card_id or preferred_machine")
		}
		if runtime.GOOS == "windows" {
			if !validLinkPipe(c.LinkSocket) {
				return errors.New("Windows routing needs a local registered Kitshn link pipe")
			}
		} else if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
			if !filepath.IsAbs(c.LinkSocket) || filepath.Clean(c.LinkSocket) != c.LinkSocket {
				return errors.New("routing needs an absolute registered link_socket")
			}
		} else {
			return errors.New("Kitshn socket peer verification is not implemented on this platform")
		}
	}
	if c.ProbeIntervalSeconds < 0 || c.ProbeIntervalSeconds > 300 || (c.ProbeIntervalSeconds > 0 && c.ProbeIntervalSeconds < 60) {
		return errors.New("probe_interval_seconds must be 0 or between 60 and 300")
	}
	return nil
}

// A registered link pipe is local and includes the daemon's per-start suffix.
func validLinkPipe(path string) bool {
	const prefix = `\\.\pipe\kitshn-`
	if len(path) <= len(prefix) || len(path) > 240 || !strings.EqualFold(path[:len(prefix)], prefix) {
		return false
	}
	return !strings.ContainsAny(path[len(prefix):], `\/`+":") &&
		strings.IndexFunc(path[len(prefix):], unicode.IsControl) < 0 &&
		linkPipeSuffixPattern.MatchString(path[len(prefix):])
}

func (c Config) probeInterval() time.Duration {
	if c.ProbeIntervalSeconds == 0 {
		return 60 * time.Second
	}
	return time.Duration(c.ProbeIntervalSeconds) * time.Second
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
