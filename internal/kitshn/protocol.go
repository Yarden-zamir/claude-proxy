package kitshn

import (
	"fmt"
	"strconv"
	"strings"
)

// Protocol is the KITSHN_PROTOCOL of @kitshn/local that this provider speaks (K-724).
// Kitshn ships no Go package, so this repeats its value and port of matchProtocol.
// Revisit when kitshn ships a Go package or a machine-readable protocol file per release.
const Protocol = "2.3.0"

// K-725: a daemon before K-724 names only its major.
const legacyDaemonProtocol = "2.0.0"

const updateProvider = "install a claude-proxy release that speaks kitshn protocol " + Protocol
const updateKitshn = "run kitshn rollout <version> (K-636)"

// RefusedError is a refusal that a retry does not fix until one side updates:
// a daemon error reply, or another protocol major (K-725).
type RefusedError struct{ Reason string }

func (e RefusedError) Error() string { return "Kitshn refused the request: " + e.Reason }

type protocolVersion struct{ major, minor, patch int }

// parseProtocol takes `<major>.<minor>.<patch>` with no leading zeros and nothing else.
func parseProtocol(text string) (protocolVersion, bool) {
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return protocolVersion{}, false
	}
	var numbers [3]int
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || strconv.Itoa(value) != part {
			return protocolVersion{}, false
		}
		numbers[i] = value
	}
	return protocolVersion{numbers[0], numbers[1], numbers[2]}, true
}

// matchDaemon is matchProtocol of @kitshn/local with this provider as "ours".
// The same minor gives no warning. Another minor gives a warning to log once.
// Another major or no version gives a RefusedError.
func matchDaemon(daemon string) (warning string, err error) {
	own, ok := parseProtocol(Protocol)
	if !ok {
		panic("claude-proxy has a bad kitshn protocol version " + Protocol)
	}
	other, ok := parseProtocol(daemon)
	if !ok {
		if len(daemon) > 40 {
			daemon = daemon[:40]
		}
		return "", RefusedError{fmt.Sprintf("the kitshn daemon names the kitshn protocol %q, which is no version; claude-proxy speaks %s. Update the kitshn daemon: %s (K-724).", daemon, Protocol, updateKitshn)}
	}
	if own.major == other.major && own.minor == other.minor {
		return "", nil
	}
	older, update := "claude-proxy", updateProvider
	if own.major > other.major || own.major == other.major && own.minor > other.minor {
		older, update = "the kitshn daemon", updateKitshn
	}
	pair := fmt.Sprintf("claude-proxy speaks kitshn protocol %s and the kitshn daemon speaks %s", Protocol, daemon)
	if own.major != other.major {
		return "", RefusedError{fmt.Sprintf("%s: the major versions differ, so claude-proxy refuses the kitshn daemon. Update %s: %s (K-724).", pair, older, update)}
	}
	return fmt.Sprintf("%s: %s ignores what it does not know. Update %s: %s (K-724).", pair, older, older, update), nil
}
