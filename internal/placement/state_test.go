package placement

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMachineOwnsPlacementAndSharedOnlyOwnsDefaults(t *testing.T) {
	state, err := Parse(Parts{
		Shared:  json.RawMessage(`{"probeIntervalSeconds":60}`),
		Machine: json.RawMessage(`{"enabled":true,"role":"client","preferredMachine":"publisher-123","listenPort":19000,"proxyPort":19001}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if state != (State{Enabled: true, Role: "client", ListenPort: 19000, ProxyPort: 19001, PreferredMachine: "publisher-123", ProbeIntervalSeconds: 60}) {
		t.Fatalf("unexpected placement: %+v", state)
	}
	if err := state.ValidateFor("publisher-123"); err == nil {
		t.Fatal("accepted a routing loop")
	}
	if err := state.ValidateFor("client-456"); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`{"enabled":true}`, `{"role":"publish"}`, `{"preferredMachine":"publisher-123"}`} {
		if _, err := Parse(Parts{Shared: json.RawMessage(part)}); err == nil {
			t.Fatalf("accepted placement from shared state: %s", part)
		}
	}
	defaults, err := Parse(Parts{})
	if err != nil || defaults.Enabled || defaults.Role != "local" {
		t.Fatalf("unassigned provider must start disabled: %+v, %v", defaults, err)
	}
	publisher, err := Parse(Parts{Machine: json.RawMessage(`{"enabled":true,"role":"publish","proxyPort":8317}`)})
	if err != nil || !publisher.Enabled || publisher.ListenPort != 18318 || publisher.ProxyPort != 8317 {
		t.Fatalf("publisher cannot use its existing local core: %+v, %v", publisher, err)
	}
}

func TestRejectsUnsafeOrMisplacedStateWithoutEchoingValues(t *testing.T) {
	for _, raw := range []string{
		`{"enabled":true,"role":"remote"}`,
		`{"enabled":true,"role":"client"}`,
		`{"role":"client","preferredMachine":"../other"}`,
		`{"role":"local","preferredMachine":"publisher-123"}`,
		`{"listenPort":0}`,
		`{"proxyPort":65536}`,
		`{"listenPort":8318,"proxyPort":8318}`,
		`{"managementKey":"private-state-value"}`,
		`{"probeIntervalSeconds":4}`,
		`{} {}`,
		`[]`,
		`"private-state-value"`,
	} {
		_, err := Parse(Parts{Machine: json.RawMessage(raw)})
		if err == nil {
			t.Fatalf("accepted unsafe machine part: %s", raw)
		}
		if strings.Contains(err.Error(), "private-state-value") {
			t.Fatal("invalid state was echoed in the error")
		}
	}
	for _, raw := range []string{`{"probeIntervalSeconds":0}`, `{"probeIntervalSeconds":59}`, `{"probeIntervalSeconds":301}`, `{"apiKey":"private-state-value"}`} {
		if _, err := Parse(Parts{Shared: json.RawMessage(raw)}); err == nil {
			t.Fatalf("accepted invalid shared defaults: %s", raw)
		}
	}
}
