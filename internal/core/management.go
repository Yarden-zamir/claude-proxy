package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// KeyFile holds the key of the core's management API. The gateway makes it, and it never leaves the machine.
const KeyFile = "management-key"

func managementKey(dataDir string) (string, error) {
	path := filepath.Join(dataDir, KeyFile)
	if data, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(data)); key != "" {
			return key, nil
		}
		return "", errors.New("the file " + KeyFile + " is empty; delete it to make a new key")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	key := hex.EncodeToString(random[:])
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return managementKey(dataDir)
	}
	if err != nil {
		return "", err
	}
	_, writeErr := file.WriteString(key + "\n")
	return key, errors.Join(writeErr, file.Close())
}

var errUnknownConfig = errors.New("cannot add a management key to this CLIProxyAPI config; set management.secret-key and put the same key in " + KeyFile)

var (
	managementBlock = regexp.MustCompile(`(?m)^management:[ \t]*(?:#.*)?\r?\n`)
	managementAny   = regexp.MustCompile(`(?m)^(?:remote-)?management:`)
	secretLine      = regexp.MustCompile(`(?m)^[ \t]+secret-key:.*\r?\n?`)
	nextSection     = regexp.MustCompile(`(?m)^[^\s#]`)
)

// enableManagement writes key into the config of a core whose management API is off, and changes nothing else. The
// core replaces the key in the file with its hash. A key that somebody else set stays: such a core answers ErrKey.
func enableManagement(path, key string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return errors.New("cannot read the config of the local CLIProxyAPI")
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
		return errUnknownConfig
	}
	text, line := string(data), "  secret-key: \""+key+"\"\n"
	if block := managementBlock.FindStringIndex(text); block != nil {
		end := len(text)
		if next := nextSection.FindStringIndex(text[block[1]:]); next != nil {
			end = block[1] + next[0]
		}
		body := secretLine.ReplaceAllString(text[block[1]:end], "")
		text = text[:block[1]] + line + body + text[end:]
	} else if managementAny.MatchString(text) {
		return errUnknownConfig
	} else {
		text = strings.TrimRight(text, "\n") + "\n\nmanagement:\n  allow-remote: false\n" + line
	}
	if text == string(data) {
		return nil // The key is there already, and the core has yet to read it.
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".config-")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, writeErr := temporary.WriteString(text)
	if err := errors.Join(writeErr, temporary.Chmod(info.Mode().Perm()), temporary.Close()); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
