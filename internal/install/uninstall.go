package install

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"unicode/utf16"

	recipe "github.com/Yarden-zamir/claude-proxy"
	"github.com/Yarden-zamir/claude-proxy/internal/service"
)

// Remove withdraws only the gateway. The independently supervised core,
// account authorizations, keys and private first backups remain available.
func Remove(dataDir string) error {
	if !filepath.IsAbs(dataDir) {
		return errors.New("the proxy data directory must be absolute")
	}
	manifest, err := recipe.Load()
	if err != nil {
		return err
	}
	platform, exists := manifest.Platforms[runtime.GOOS]
	if !exists {
		return errors.New("this platform has no proxy recipe")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	// Restore the client before closing the listener, so new turns never point
	// at a port this action has just stopped.
	if err := service.RestoreClient(filepath.Join(home, ".claude", "settings.json"), dataDir); err != nil {
		return err
	}
	if err := removeUserService(home, platform, dataDir, run); err != nil {
		return err
	}
	err = os.Remove(filepath.Join(dataDir, "installed-gateway.sha256"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func removeUserService(home string, platform recipe.Platform, dataDir string, command func(string, ...string) error) error {
	var path string
	switch platform.Supervisor {
	case "launchd":
		path = filepath.Join(home, "Library", "LaunchAgents", platform.Service+".plist")
		domain := "gui/" + strconv.Itoa(os.Getuid())
		if command("launchctl", "print", domain+"/"+platform.Service) == nil {
			if err := command("launchctl", "bootout", domain+"/"+platform.Service); err != nil {
				return err
			}
		}
	case "systemd-user":
		path = filepath.Join(home, ".config", "systemd", "user", platform.Service+".service")
		if _, err := os.Stat(path); err == nil {
			if err := command("systemctl", "--user", "disable", "--now", platform.Service+".service"); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	case "task-scheduler":
		backup := ps(filepath.Join(dataDir, "before-provider-"+platform.Service+".xml"))
		script := "$ErrorActionPreference='Stop'\n$name=" + ps(platform.Service) + "\n$old=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue\n" +
			"if($old){" + stopWindowsTask() + ";Unregister-ScheduledTask -TaskName $name -Confirm:$false}\n" +
			"if(Test-Path -LiteralPath " + backup + "){Register-ScheduledTask -TaskName $name -Xml (Get-Content -Raw -LiteralPath " + backup + ") -Force | Out-Null;Start-ScheduledTask -TaskName $name}\n"
		units := utf16.Encode([]rune(script))
		data := make([]byte, 2*len(units))
		for i, value := range units {
			binary.LittleEndian.PutUint16(data[2*i:], value)
		}
		return command("powershell.exe", "-NoProfile", "-EncodedCommand", base64.StdEncoding.EncodeToString(data))
	default:
		return errors.New("unsupported user service supervisor")
	}
	before, err := os.ReadFile(filepath.Join(dataDir, "before-provider-"+filepath.Base(path)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := os.WriteFile(path, before, 0600); err != nil {
			return err
		}
	} else if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if platform.Supervisor == "systemd-user" {
		if err := command("systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		if before != nil {
			return command("systemctl", "--user", "enable", "--now", platform.Service+".service")
		}
	} else if before != nil {
		return command("launchctl", "bootstrap", "gui/"+strconv.Itoa(os.Getuid()), path)
	}
	return nil
}
