package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Yarden-zamir/claude-proxy/internal/deploy"
	"github.com/Yarden-zamir/claude-proxy/internal/install"
	"github.com/Yarden-zamir/claude-proxy/internal/service"
)

func main() {
	version := flag.Bool(deploy.VersionFlag, false, "print the version and kitshn protocol, then exit")
	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatal("cannot locate the user home")
	}
	dataDir := flag.String("data-dir", filepath.Join(home, ".local", "share", "t3-claude-proxy"), "local proxy data directory")
	kitshnCLI := flag.String("kitshn", "", "absolute path to the Kitshn CLI")
	installService := flag.Bool("install", false, "install or update this gateway's user service")
	uninstallService := flag.Bool("uninstall", false, "remove the gateway service and restore its original client settings; keep the core")
	proxyPort := flag.Int("proxy-port", 0, "existing local CLIProxyAPI port; detected from its config by default")
	listenPort := flag.Int("listen-port", 0, "initial gateway port; 8317 by default")
	flag.Parse()
	if *version {
		fmt.Println(deploy.VersionLine())
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *uninstallService {
		if *installService {
			log.Fatal("choose either -install or -uninstall")
		}
		if err := install.Remove(*dataDir); err != nil {
			log.Fatal(err)
		}
		log.Print("proxy gateway removed; local core kept running")
		return
	}
	if *kitshnCLI == "" {
		*kitshnCLI, err = exec.LookPath("kitshn")
		if err != nil {
			log.Fatal("Kitshn is not on PATH; pass its absolute path with -kitshn")
		}
	}
	if *installService {
		if err := install.Apply(install.Options{DataDir: *dataDir, KitshnCLI: *kitshnCLI, ProxyPort: *proxyPort, ListenPort: *listenPort}); err != nil {
			log.Fatal(err)
		}
		log.Print("proxy gateway user service installed")
		return
	}
	runner, err := service.New(*dataDir, *kitshnCLI)
	if err != nil {
		log.Fatal(err)
	}
	runner.RestartCore = install.RestartCore
	if err := runner.Run(ctx); err != nil {
		if errors.Is(err, service.ErrRestart) {
			log.Print("a deploy replaced the gateway; exiting so its supervisor starts the new binary")
			os.Exit(deploy.ExitRestart)
		}
		log.Fatal(err)
	}
}
