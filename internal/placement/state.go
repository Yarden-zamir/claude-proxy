// Package placement validates the non-secret desired state supplied by Kitshn.
// Platform behavior belongs to the package; machine assignments belong to this state.
package placement

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const Kind = "claude-proxy.settings"

type Parts struct {
	Shared  json.RawMessage `json:"shared"`
	Machine json.RawMessage `json:"machine"`
}

type State struct {
	Enabled              bool
	Role                 string
	ListenPort           int
	ProxyPort            int
	PreferredMachine     string
	ProbeIntervalSeconds int
}

type sharedPart struct {
	ProbeIntervalSeconds *int `json:"probeIntervalSeconds"`
}

type machinePart struct {
	Enabled          *bool   `json:"enabled"`
	Role             *string `json:"role"`
	ListenPort       *int    `json:"listenPort"`
	ProxyPort        *int    `json:"proxyPort"`
	PreferredMachine string  `json:"preferredMachine"`
}

var machineID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)

// Parse keeps placement out of shared state: every provider receives the shared
// part, and Kitshn permits other provider instances to write it. Neither part is
// an access grant. The publishing gateway still checks every caller with Kitshn.
func Parse(parts Parts) (State, error) {
	var shared sharedPart
	var machine machinePart
	if err := decodePart(parts.Shared, &shared); err != nil {
		return State{}, errors.New("invalid shared proxy settings")
	}
	if err := decodePart(parts.Machine, &machine); err != nil {
		return State{}, errors.New("invalid machine proxy settings")
	}
	state := State{Role: "local", ListenPort: 8317, ProxyPort: 8318, ProbeIntervalSeconds: 300}
	if machine.Enabled != nil {
		state.Enabled = *machine.Enabled
	}
	if machine.Role != nil {
		state.Role = *machine.Role
	}
	switch state.Role {
	case "local", "client":
	case "publish":
		state.ListenPort = 18318
	default:
		return State{}, errors.New("proxy role must be local, client, or publish")
	}
	if machine.ListenPort != nil {
		state.ListenPort = *machine.ListenPort
	}
	if machine.ProxyPort != nil {
		state.ProxyPort = *machine.ProxyPort
	}
	if state.ListenPort < 1 || state.ListenPort > 65535 || state.ProxyPort < 1 || state.ProxyPort > 65535 || state.ListenPort == state.ProxyPort {
		return State{}, errors.New("proxy ports must be different and between 1 and 65535")
	}
	if shared.ProbeIntervalSeconds != nil {
		state.ProbeIntervalSeconds = *shared.ProbeIntervalSeconds
	}
	if state.ProbeIntervalSeconds < 60 || state.ProbeIntervalSeconds > 300 {
		return State{}, errors.New("probe interval must be between 60 and 300 seconds")
	}
	state.PreferredMachine = machine.PreferredMachine
	if state.Role == "client" {
		if !machineID.MatchString(state.PreferredMachine) {
			return State{}, errors.New("client role needs a preferred machine ID")
		}
	} else if state.PreferredMachine != "" {
		return State{}, errors.New("only a client can select a preferred machine")
	}
	return state, nil
}

func (s State) ValidateFor(localMachine string) error {
	if s.Role == "client" && s.PreferredMachine == localMachine {
		return errors.New("a proxy cannot route to its own machine")
	}
	return nil
}

func decodePart(raw json.RawMessage, into any) error {
	if len(raw) > 64*1024 {
		return errors.New("state part is too large")
	}
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("state part must contain one JSON object")
	}
	return nil
}

// Schema is descriptive metadata for Kitshn's future state editor. Parse is the
// authority for validation: Kitshn stores desired values without checking it.
var Schema = json.RawMessage(`{
  "anyOf": [
    {
      "title": "Shared behavior defaults",
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "probeIntervalSeconds": {"type": "integer", "minimum": 60, "maximum": 300, "default": 300}
      }
    },
    {
      "title": "Machine placement",
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "enabled": {"type": "boolean", "default": false},
        "role": {"enum": ["local", "client", "publish"], "default": "local"},
        "listenPort": {"type": "integer", "minimum": 1, "maximum": 65535},
        "proxyPort": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 8318},
        "preferredMachine": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,127}$"}
      }
    }
  ]
}`)
