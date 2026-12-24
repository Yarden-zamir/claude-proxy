package placement

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for raw, want := range map[string]State{
		``:                                {ListenPort: 8317, ProxyPort: 8318},
		`{}`:                              {ListenPort: 8317, ProxyPort: 8318},
		`{"enabled":true,"role":"local"}`: {Enabled: true, ListenPort: 8317, ProxyPort: 8318},
		`{"enabled":true,"listenPort":18318,"proxyPort":8317}`: {Enabled: true, ListenPort: 18318, ProxyPort: 8317},
	} {
		// The shared part had settings before; a stored one must not stop the proxy.
		got, err := Parse(Parts{Machine: json.RawMessage(raw), Shared: json.RawMessage(`{"probeIntervalSeconds":60}`)})
		if err != nil || got != want {
			t.Errorf("Parse(%s) = %+v, %v", raw, got, err)
		}
	}
}

func TestRejectsUnsafeStateWithoutEchoingValues(t *testing.T) {
	for _, raw := range []string{
		`{"role":"publish"}`,
		`{"role":"client","preferredMachine":"publisher-123"}`,
		`{"listenPort":0}`,
		`{"proxyPort":65536}`,
		`{"listenPort":8318,"proxyPort":8318}`,
		`{"managementKey":"private-state-value"}`,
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
}
