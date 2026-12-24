// Package placement validates the non-secret desired state supplied by Kitshn.
// Platform behavior belongs to the package; machine assignments belong to this state.
package placement

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

type Parts struct {
	Shared  json.RawMessage `json:"shared"`
	Machine json.RawMessage `json:"machine"`
}

type State struct {
	Enabled bool
	// ListenPort is where local apps call the gateway. ProxyPort is where the gateway calls CLIProxyAPI.
	ListenPort int
	ProxyPort  int
}

type machinePart struct {
	Enabled *bool `json:"enabled"`
	// Role is accepted as "local", its only value, because stored placements name it.
	Role       *string `json:"role"`
	ListenPort *int    `json:"listenPort"`
	ProxyPort  *int    `json:"proxyPort"`
}

// Parse reads the machine part. The shared part has no settings.
func Parse(parts Parts) (State, error) {
	var machine machinePart
	if err := decodePart(parts.Machine, &machine); err != nil {
		return State{}, errors.New("invalid machine proxy settings: use enabled, listenPort and proxyPort")
	}
	if machine.Role != nil && *machine.Role != "local" {
		return State{}, errors.New("the proxy serves only its own machine; remove role from its settings")
	}
	state := State{ListenPort: 8317, ProxyPort: 8318}
	if machine.Enabled != nil {
		state.Enabled = *machine.Enabled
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
	return state, nil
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
