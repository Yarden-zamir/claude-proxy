package install

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	recipe "github.com/Yarden-zamir/claude-proxy"
)

func TestReadsTheExistingCorePortWithoutReadingCredentialsIntoState(t *testing.T) {
	for _, example := range []struct {
		text string
		port int
	}{
		{`{"port":8318,"api-keys":["synthetic-local-key"]}`, 8318},
		{"host: 127.0.0.1\nport: 8317\napi-keys:\n  - synthetic-local-key\n", 8317},
		{"port: 19000 # custom loopback core\n", 19000},
		{"port: wrong\n", 0},
	} {
		if got := corePort([]byte(example.text)); got != example.port {
			t.Fatalf("core port: got %d, want %d", got, example.port)
		}
	}
}

func TestAdoptionKeepsTheCoreRunningAndOnlyRestartsChangedGateways(t *testing.T) {
	for _, supervisor := range []string{"launchd", "systemd-user"} {
		t.Run(supervisor, func(t *testing.T) {
			home, dataDir := t.TempDir(), t.TempDir()
			var commands []string
			command := func(name string, args ...string) error {
				commands = append(commands, strings.Join(append([]string{name}, args...), " "))
				return nil // An existing harmless service is already running.
			}
			for _, test := range []struct {
				service string
				restart bool
			}{{"test-core", false}, {"test-gateway", true}} {
				platform := recipe.Platform{Supervisor: supervisor, Service: test.service}
				if err := applyUserService(home, platform, "/synthetic/proxy", []string{"-test"}, dataDir, true, test.restart, command); err != nil {
					t.Fatal(err)
				}
			}
			log := strings.Join(commands, "\n")
			for _, invocation := range commands {
				if strings.Contains(invocation, "test-core") && (strings.Contains(invocation, "bootout") || strings.Contains(invocation, "restart")) {
					t.Fatal("adopting the core would interrupt live Claude traffic")
				}
			}
			if supervisor == "launchd" && !strings.Contains(log, "bootout") || supervisor == "systemd-user" && !strings.Contains(log, "restart test-gateway") {
				t.Fatal("a changed gateway would keep its old executable")
			}
			commands = nil
			platform := recipe.Platform{Supervisor: supervisor, Service: "test-gateway"}
			if err := applyUserService(home, platform, "/synthetic/proxy", []string{"-test"}, dataDir, false, true, command); err != nil {
				t.Fatal(err)
			}
			if log = strings.Join(commands, "\n"); strings.Contains(log, "bootout") || strings.Contains(log, "restart") {
				t.Fatal("an identical reinstall would restart the gateway")
			}
		})
	}
}

func TestUserServiceEscapingPreservesLiteralArguments(t *testing.T) {
	args := []string{"-data-dir", `/Users/test/a & b/<proxy>`, "-kitshn", `/Users/test/quote" & path/kitshn`}
	unit := launchdUnit("test.proxy", "/path/proxy", args, "/path/data")
	decoder := xml.NewDecoder(strings.NewReader(unit))
	var values []string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "string" {
			var value string
			if err := decoder.DecodeElement(&value, &start); err != nil {
				t.Fatal(err)
			}
			values = append(values, value)
		}
	}
	for _, want := range args {
		found := false
		for _, got := range values {
			found = found || got == want
		}
		if !found {
			t.Fatalf("plist changed an argument: %q", want)
		}
	}
	systemd := systemdUnit("/home/a space/proxy", []string{"-data-dir", `/home/100%/$literal/quote"`})
	if !strings.Contains(systemd, `"/home/a space/proxy"`) || !strings.Contains(systemd, `100%%/$$literal/quote\"`) {
		t.Fatal("systemd can expand a literal path as a specifier or environment variable")
	}
}

func TestAdoptionBacksUpTheOldUnitOnceAndIsIdempotent(t *testing.T) {
	data := t.TempDir()
	path := filepath.Join(t.TempDir(), "proxy.service")
	if err := os.WriteFile(path, []byte("old unit"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"new unit", "newer unit"} {
		changed, err := writeUnit(path, unit, data)
		if err != nil || !changed {
			t.Fatalf("unit was not updated: %v", err)
		}
	}
	if changed, err := writeUnit(path, "newer unit", data); err != nil || changed {
		t.Fatalf("identical install changed the service: %v", err)
	}
	backup, err := os.ReadFile(filepath.Join(data, "before-provider-proxy.service"))
	if err != nil || string(backup) != "old unit" {
		t.Fatal("a reinstall overwrote the original service backup")
	}
}

func TestLoadedLaunchdCoreStartsWithoutInterruptingARunningJob(t *testing.T) {
	for _, initiallyRunning := range []bool{false, true} {
		running, starts := initiallyRunning, 0
		command := func(name string, args ...string) error {
			if name != "launchctl" || len(args) != 2 {
				t.Fatalf("unexpected supervisor command: %s %q", name, args)
			}
			switch args[0] {
			case "print": // Loaded jobs can be either running or stopped.
			case "kickstart": // No -k: an existing process must survive.
				if !running {
					running = true
					starts++
				}
			default:
				t.Fatalf("a loaded core must not be unloaded or replaced: %q", args)
			}
			return nil
		}
		platform := recipe.Platform{Supervisor: "launchd", Service: "synthetic-core"}
		if err := applyUserService(t.TempDir(), platform, "/synthetic/core", nil, t.TempDir(), true, false, command); err != nil {
			t.Fatal(err)
		}
		if !running || initiallyRunning && starts != 0 || !initiallyRunning && starts != 1 {
			t.Fatalf("core adoption: initially running=%v, finally running=%v, starts=%d", initiallyRunning, running, starts)
		}
	}
}
