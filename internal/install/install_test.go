package install

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	recipe "github.com/Yarden-zamir/claude-proxy"
	"github.com/Yarden-zamir/claude-proxy/internal/coreconfig"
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
		if got := coreconfig.Port([]byte(example.text)); got != example.port {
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

func TestExistingCoreServiceDefinitionIsNeverRewritten(t *testing.T) {
	for _, supervisor := range []string{"launchd", "systemd-user"} {
		t.Run(supervisor, func(t *testing.T) {
			home, dataDir := t.TempDir(), t.TempDir()
			path := filepath.Join(home, "Library", "LaunchAgents", "synthetic-core.plist")
			if supervisor == "systemd-user" {
				path = filepath.Join(home, ".config", "systemd", "user", "synthetic-core.service")
			}
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			const original = "original customized core definition"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			command := func(string, ...string) error { return nil }
			if err := applyUserService(home, recipe.Platform{Supervisor: supervisor, Service: "synthetic-core"}, "/new/core", []string{"-changed"}, dataDir, true, false, command); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != original {
				t.Fatal("adoption rewrote an existing core definition")
			}
		})
	}
}

func TestLinuxInstallationRequiresExistingLingerAuthorization(t *testing.T) {
	for _, value := range []string{"no\n", "", "unexpected\n"} {
		if err := requireLinger(func() ([]byte, error) { return []byte(value), nil }); err == nil {
			t.Fatalf("accepted Linger=%q", value)
		}
	}
	if err := requireLinger(func() ([]byte, error) { return []byte("yes\n"), nil }); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsTaskHasAHeadlessWatchdogAndPreservesTheCore(t *testing.T) {
	var task struct {
		Triggers struct {
			Time struct{ Repetition struct{ Interval string } } `xml:"TimeTrigger"`
		}
		Actions struct {
			Exec struct{ Command, Arguments string }
		}
	}
	if err := xml.Unmarshal([]byte(strings.Replace(windowsTaskXML(`--headless "C:\a directory\gateway.exe" -test`), "UTF-16", "UTF-8", 1)), &task); err != nil {
		t.Fatal(err)
	}
	if task.Actions.Exec.Command != "conhost.exe" || task.Triggers.Time.Repetition.Interval != "PT5M" {
		t.Fatal("task lacks a headless action or a repeating time watchdog")
	}
	core := windowsTaskScript("core", "new.exe", nil, t.TempDir(), true, false)
	if !strings.Contains(core, "$different=(!$old) -or ($false -and") {
		t.Fatal("installer would replace the existing core task")
	}
}

func TestUninstallRestoresTheFirstGatewayDefinitionAndNeverTouchesCore(t *testing.T) {
	for _, supervisor := range []string{"launchd", "systemd-user"} {
		for _, restore := range []bool{false, true} {
			home, dataDir := t.TempDir(), t.TempDir()
			path := filepath.Join(home, "Library", "LaunchAgents", "synthetic-gateway.plist")
			if supervisor == "systemd-user" {
				path = filepath.Join(home, ".config", "systemd", "user", "synthetic-gateway.service")
			}
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("new gateway"), 0600); err != nil {
				t.Fatal(err)
			}
			if restore {
				if err := os.WriteFile(filepath.Join(dataDir, "before-provider-"+filepath.Base(path)), []byte("original gateway"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			command := func(name string, args ...string) error {
				if strings.Contains(strings.Join(args, " "), "core") {
					t.Fatal("uninstall touched the core")
				}
				return nil
			}
			if err := removeUserService(home, recipe.Platform{Supervisor: supervisor, Service: "synthetic-gateway"}, dataDir, command); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if restore && (err != nil || string(data) != "original gateway") || !restore && !os.IsNotExist(err) {
				t.Fatalf("gateway rollback restore=%v: %q, %v", restore, data, err)
			}
		}
	}
}
