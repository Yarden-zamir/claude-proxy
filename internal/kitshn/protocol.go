package kitshn

import (
	"fmt"
	"strconv"
	"strings"
)

// Protocol is the V3_PROTOCOL of kitshn daemon v3 (packages/daemon/src/v3/protocol.ts).
const Protocol = "4.8.0"

const updateProvider = "install a claude-proxy release that speaks kitshn protocol " + Protocol
const updateKitshn = "upgrade the kitshn daemon to v3"

// RefusedError is a refusal that a retry does not fix until one side updates:
// a daemon error reply, or another protocol major.
// Code is the kitshn error code of a refused `call-op`, such as "not-found", or "" when the reply names none.
type RefusedError struct{ Reason, Code string }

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

// matchDaemon checks the running kitshn daemon's protocol version against Protocol.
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
		return "", RefusedError{Reason: fmt.Sprintf("the kitshn daemon names the kitshn protocol %q, which is no version; claude-proxy speaks %s. Update the kitshn daemon: %s.", daemon, Protocol, updateKitshn)}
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
		return "", RefusedError{Reason: fmt.Sprintf("%s: the major versions differ, so claude-proxy refuses the kitshn daemon. Update %s: %s.", pair, older, update)}
	}
	return fmt.Sprintf("%s: %s ignores what it does not know. Update %s: %s.", pair, older, older, update), nil
}

// SpeaksAccounts reports whether the daemon protocol supports manifest `authOrigins`/`issues`,
// `card-issue`, and audience-bound attested `check` (kitshn protocol 4.6.0 or later).
func SpeaksAccounts(daemon string) bool {
	version, ok := parseProtocol(daemon)
	return ok && (version.major > 4 || (version.major == 4 && version.minor >= 6))
}
