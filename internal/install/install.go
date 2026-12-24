// Package install adopts an existing local CLIProxyAPI and installs the
// portable Kitshn gateway as a user service. It never moves account credentials.
package install

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf16"

	recipe "github.com/Yarden-zamir/claude-proxy"
	"github.com/Yarden-zamir/claude-proxy/internal/coreconfig"
	"github.com/Yarden-zamir/claude-proxy/internal/placement"
)

type Options struct {
	DataDir, KitshnCLI    string
	ProxyPort, ListenPort int
}

func Apply(options Options) error {
	manifest, err := recipe.Load()
	if err != nil {
		return err
	}
	platform, exists := manifest.Platforms[runtime.GOOS]
	if !exists {
		return errors.New("this platform has no proxy recipe")
	}
	if !filepath.IsAbs(options.DataDir) || !filepath.IsAbs(options.KitshnCLI) || strings.ContainsAny(options.DataDir+options.KitshnCLI, "\r\n\x00") {
		return errors.New("installation paths must be absolute and contain no control characters")
	}
	replace := strings.NewReplacer("{suffix}", platform.Suffix, "{data}", options.DataDir, "{kitshn}", options.KitshnCLI)
	executable := filepath.Join(options.DataDir, filepath.FromSlash(replace.Replace(manifest.Gateway.Executable)))
	core := filepath.Join(options.DataDir, filepath.FromSlash(replace.Replace(manifest.Core.Executable)))
	for _, path := range []string{core, options.KitshnCLI, filepath.Join(options.DataDir, "client-key")} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return errors.New("the local proxy binaries, Kitshn, and private client key must exist first")
		}
	}
	config, err := os.ReadFile(filepath.Join(options.DataDir, manifest.Core.Config))
	if err != nil {
		return errors.New("the existing local proxy configuration is missing")
	}
	if options.ProxyPort == 0 {
		options.ProxyPort = coreconfig.Port(config)
	}
	if platform.Supervisor == "systemd-user" {
		if err := requireLinger(func() ([]byte, error) {
			return exec.Command("loginctl", "show-user", strconv.Itoa(os.Getuid()), "--property=Linger", "--value").Output()
		}); err != nil {
			return err
		}
	}
	if _, err := os.Stat(filepath.Join(options.DataDir, "provider-instance")); errors.Is(err, os.ErrNotExist) {
		seed := map[string]any{"enabled": true, "proxyPort": options.ProxyPort}
		if options.ListenPort != 0 {
			seed["listenPort"] = options.ListenPort
		}
		initial, _ := json.MarshalIndent(seed, "", "  ")
		if _, err := placement.Parse(placement.Parts{Machine: initial}); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(options.DataDir, "initial-placement.json"), append(initial, '\n'), 0600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	arguments := make([]string, len(manifest.Gateway.Arguments))
	for i, arg := range manifest.Gateway.Arguments {
		arguments[i] = replace.Replace(arg)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(data)
	digest := hex.EncodeToString(hash[:])
	// A versioned executable also permits Windows to update while the previous
	// executable is running. Keep the old version until the service has switched.
	extension := filepath.Ext(executable)
	executable = strings.TrimSuffix(executable, extension) + "-" + digest[:16] + extension
	if err := os.MkdirAll(filepath.Dir(executable), 0700); err != nil {
		return err
	}
	if installed, err := os.ReadFile(executable); err != nil || sha256.Sum256(installed) != hash {
		if err := os.WriteFile(executable, data, 0755); err != nil {
			return err
		}
	}
	previous, _ := os.ReadFile(filepath.Join(options.DataDir, "installed-gateway.sha256"))
	changed := strings.TrimSpace(string(previous)) != digest
	coreArguments := make([]string, len(manifest.Core.Arguments))
	for i, arg := range manifest.Core.Arguments {
		coreArguments[i] = replace.Replace(arg)
	}
	corePlatform := platform
	corePlatform.Service = platform.CoreService
	// Start a missing core, but keep an already-running core and its streams alive.
	if err := applyNative(corePlatform, core, coreArguments, options.DataDir, false, false); err != nil {
		return err
	}
	if err := applyNative(platform, executable, arguments, options.DataDir, changed, true); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(options.DataDir, "installed-gateway.sha256"), []byte(digest+"\n"), 0600)
}

// RestartCore restarts the service of the core after an update. It changes no service definition.
func RestartCore() error {
	manifest, err := recipe.Load()
	if err != nil {
		return err
	}
	platform := manifest.Platforms[runtime.GOOS]
	return restartService(platform.Supervisor, platform.CoreService, run)
}

func restartService(supervisor, name string, command func(string, ...string) error) error {
	switch supervisor {
	case "launchd":
		return command("launchctl", "kickstart", "-k", "gui/"+strconv.Itoa(os.Getuid())+"/"+name)
	case "systemd-user":
		return command("systemctl", "--user", "restart", name+".service")
	case "task-scheduler":
		return command("powershell.exe", "-NoProfile", "-Command",
			"$ErrorActionPreference='Stop';$name="+ps(name)+";$old=Get-ScheduledTask -TaskName $name;"+stopWindowsTask()+";Start-ScheduledTask -TaskName $name")
	default:
		return errors.New("unsupported user service supervisor")
	}
}

func requireLinger(query func() ([]byte, error)) error {
	value, err := query()
	if err != nil || strings.TrimSpace(string(value)) != "yes" {
		return errors.New("Linux user services require loginctl Linger=yes; enable linger for this user before installing")
	}
	return nil
}

func applyNative(platform recipe.Platform, executable string, arguments []string, dataDir string, changed, canRestart bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return applyUserService(home, platform, executable, arguments, dataDir, changed, canRestart, run)
}

func applyUserService(home string, platform recipe.Platform, executable string, arguments []string, dataDir string, changed, canRestart bool, command func(string, ...string) error) error {
	switch platform.Supervisor {
	case "launchd":
		path := filepath.Join(home, "Library", "LaunchAgents", platform.Service+".plist")
		unit := launchdUnit(platform.Service, executable, arguments, dataDir)
		written, err := installUnit(path, unit, dataDir, canRestart)
		if err != nil {
			return err
		}
		domain := "gui/" + strconv.Itoa(os.Getuid())
		loaded := command("launchctl", "print", domain+"/"+platform.Service) == nil
		if loaded && canRestart && (written || changed) {
			if err := command("launchctl", "bootout", domain+"/"+platform.Service); err != nil {
				return err
			}
			loaded = false
		}
		if !loaded {
			if err := command("launchctl", "bootstrap", domain, path); err != nil {
				return err
			}
		} else {
			// Without -k, launchd starts a stopped job without terminating an
			// already-running one. Let launchd make that decision atomically.
			if err := command("launchctl", "kickstart", domain+"/"+platform.Service); err != nil {
				return err
			}
		}
	case "systemd-user":
		path := filepath.Join(home, ".config", "systemd", "user", platform.Service+".service")
		written, err := installUnit(path, systemdUnit(executable, arguments), dataDir, canRestart)
		if err != nil {
			return err
		}
		if err := command("systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		wasEnabled := command("systemctl", "--user", "is-enabled", platform.Service+".service") == nil
		if err := command("systemctl", "--user", "enable", platform.Service+".service"); err != nil {
			return err
		}
		if !canRestart && !written && !wasEnabled {
			fmt.Fprintln(os.Stderr, "enabled the core unit, which was disabled")
		}
		action := "start"
		if canRestart && (written || changed) {
			action = "restart"
		}
		if err := command("systemctl", "--user", action, platform.Service+".service"); err != nil {
			return err
		}
	case "task-scheduler":
		script := windowsTaskScript(platform.Service, executable, arguments, dataDir, changed, canRestart)
		units := utf16.Encode([]rune(script))
		bytes := make([]byte, len(units)*2)
		for i, unit := range units {
			binary.LittleEndian.PutUint16(bytes[i*2:], unit)
		}
		if err := command("powershell.exe", "-NoProfile", "-EncodedCommand", base64.StdEncoding.EncodeToString(bytes)); err != nil {
			return err
		}
	default:
		return errors.New("unsupported user service supervisor")
	}
	return nil
}

// Existing core units belong to their current owner. Adoption only enables
// and starts them; the recipe supplies a definition only when one is missing.
func installUnit(path, contents, dataDir string, replace bool) (bool, error) {
	if !replace {
		if _, err := os.Lstat(path); err == nil {
			return false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return writeUnit(path, contents, dataDir)
}

func writeUnit(path, contents, dataDir string) (bool, error) {
	previous, err := os.ReadFile(path)
	if err == nil && string(previous) == contents {
		return false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err == nil {
		backup, err := os.OpenFile(filepath.Join(dataDir, "before-provider-"+filepath.Base(path)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, writeErr := backup.Write(previous)
			closeErr := backup.Close()
			if writeErr != nil {
				return false, writeErr
			}
			if closeErr != nil {
				return false, closeErr
			}
		} else if !errors.Is(err, os.ErrExist) {
			return false, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(contents), 0600)
}

func run(command string, args ...string) error {
	if err := exec.Command(command, args...).Run(); err != nil {
		return fmt.Errorf("%s could not apply the proxy user service", command)
	}
	return nil
}

func systemdArg(value string) string {
	value = strings.ReplaceAll(value, "%", "%%")
	value = strings.ReplaceAll(value, "$", "$$")
	value = strings.ReplaceAll(value, "\\", "\\\\")
	return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
}

func systemdUnit(executable string, args []string) string {
	command := []string{systemdArg(executable)}
	for _, arg := range args {
		command = append(command, systemdArg(arg))
	}
	return "[Unit]\nDescription=Claude proxy\nAfter=network.target\n\n[Service]\nExecStart=" + strings.Join(command, " ") + "\nRestart=on-failure\nRestartSec=2\nUMask=0077\n\n[Install]\nWantedBy=default.target\n"
}

func xmlText(value string) string {
	var builder strings.Builder
	_ = xml.EscapeText(&builder, []byte(value))
	return builder.String()
}

func launchdUnit(label, executable string, args []string, dataDir string) string {
	all := append([]string{executable}, args...)
	var arguments strings.Builder
	for _, arg := range all {
		arguments.WriteString("<string>" + xmlText(arg) + "</string>")
	}
	logPath := xmlText(filepath.Join(dataDir, label+".log"))
	return `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>` + xmlText(label) + `</string><key>ProgramArguments</key><array>` + arguments.String() + `</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>2</integer><key>StandardOutPath</key><string>` + logPath + `</string><key>StandardErrorPath</key><string>` + logPath + `</string><key>Umask</key><integer>63</integer></dict></plist>`
}

func ps(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }

func windowsArgument(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\"") {
		return value
	}
	var out strings.Builder
	out.WriteByte('"')
	slashes := 0
	for _, c := range value {
		if c == '\\' {
			slashes++
			continue
		}
		if c == '"' {
			out.WriteString(strings.Repeat("\\", slashes*2+1))
		} else {
			out.WriteString(strings.Repeat("\\", slashes))
		}
		slashes = 0
		out.WriteRune(c)
	}
	out.WriteString(strings.Repeat("\\", slashes*2))
	out.WriteByte('"')
	return out.String()
}

func windowsTaskScript(name, executable string, args []string, dataDir string, changed, canRestart bool) string {
	var encodedArgs []string
	for _, arg := range args {
		encodedArgs = append(encodedArgs, windowsArgument(arg))
	}
	arguments := "--headless " + windowsArgument(executable)
	if len(encodedArgs) > 0 {
		arguments += " " + strings.Join(encodedArgs, " ")
	}
	restart, replace := "$false", "$false"
	if canRestart {
		replace = "$true"
		restart = "$different"
		if changed {
			restart = "$true"
		}
	}
	backup := ps(filepath.Join(dataDir, "before-provider-"+name+".xml"))
	return "$ErrorActionPreference='Stop'\n$name=" + ps(name) + "\n$arguments=" + ps(arguments) + "\n" +
		"$old=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue\n" +
		"$different=(!$old) -or (" + replace + " -and (($old.Actions[0].Execute -ne 'conhost.exe') -or ($old.Actions[0].Arguments -ne $arguments)))\n" +
		"if($old -and " + replace + " -and !(Test-Path -LiteralPath " + backup + ")){Export-ScheduledTask -TaskName $name | Set-Content -LiteralPath " + backup + "}\n" +
		"if($different){$who=[Security.SecurityElement]::Escape([Security.Principal.WindowsIdentity]::GetCurrent().Name);$xml=" + ps(windowsTaskXML(arguments)) + ";$xml=$xml.Replace('{proxy-user}',$who);Register-ScheduledTask -TaskName $name -Xml $xml -Force | Out-Null}\n" +
		"if($old -and $old.State -eq 'Disabled'){Enable-ScheduledTask -TaskName $name | Out-Null}\n" +
		"$running=$old -and $old.State -eq 'Running'\n" +
		"if($running -and (" + restart + ")){" + stopWindowsTask() + ";$running=$false}\nif(!$running){Start-ScheduledTask -TaskName $name}\n"
}

// Both triggers are necessary: a repeating logon trigger alone does not
// start its watchdog until the next sign-in (Kitshn K-622).
func windowsTaskXML(arguments string) string {
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{proxy-user}</UserId></LogonTrigger>
<TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger></Triggers>
<Principals><Principal id="Author"><UserId>{proxy-user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure><Hidden>true</Hidden><Enabled>true</Enabled></Settings>
<Actions Context="Author"><Exec><Command>conhost.exe</Command><Arguments>` + xmlText(arguments) + `</Arguments></Exec></Actions></Task>`
}

func stopWindowsTask() string {
	// Ending conhost does not end its child. Terminate only the action's exact
	// executable path, never a process selected merely by its filename.
	return "$target=$old.Actions[0].Execute;if($target -eq 'conhost.exe'){if($old.Actions[0].Arguments -match '^--headless (?:\"([^\"]+)\"|([^ ]+))'){$target=if($Matches[1]){$Matches[1]}else{$Matches[2]}}else{throw 'Unrecognized gateway task action'}};Stop-ScheduledTask -TaskName $name;Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $target } | ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate | Out-Null }"
}
