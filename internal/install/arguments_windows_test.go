package install

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestTaskArgumentsRoundTripThroughWindowsParser(t *testing.T) {
	want := []string{"proxy.exe", "", "plain", `C:\a directory\`, `quote"inside`, `%literal%`, `$literal`}
	var encoded []string
	for _, value := range want {
		encoded = append(encoded, windowsArgument(value))
	}
	got, err := windows.DecomposeCommandLine(strings.Join(encoded, " "))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("task argument parsing changed paths: got %q, want %q, error %v", got, want, err)
	}
}

func TestWindowsTaskUpdateRestartsOnlyTheGateway(t *testing.T) {
	// Substitute harmless cmdlets; never register, stop or start a real task.
	fixture := `
function Get-ScheduledTask { [pscustomobject]@{ Actions=@([pscustomobject]@{Execute='old.exe';Arguments='old'}); State='Running' } }
function Test-Path { $true }
function Get-CimInstance { }
function Enable-ScheduledTask { }
function New-ScheduledTaskAction { }
function New-ScheduledTaskTrigger { }
function New-ScheduledTaskPrincipal { }
function New-ScheduledTaskSettingsSet { }
function Register-ScheduledTask { }
function Stop-ScheduledTask { [Console]::Write('stop') }
function Start-ScheduledTask { [Console]::Write('start') }
`
	for _, test := range []struct {
		canRestart bool
		want       string
	}{{false, ""}, {true, "stopstart"}} {
		path := filepath.Join(t.TempDir(), "synthetic-tasks.ps1")
		script := fixture + windowsTaskScript("synthetic-proxy", "new.exe", []string{"new"}, t.TempDir(), false, test.canRestart)
		if err := os.WriteFile(path, []byte(script), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		output, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path).CombinedOutput()
		cancel()
		if err != nil || string(output) != test.want {
			t.Fatalf("task adoption restart=%v returned %q, error %v", test.canRestart, output, err)
		}
	}
}
