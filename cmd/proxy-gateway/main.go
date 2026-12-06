package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/deploy"
	"github.com/Yarden-zamir/claude-proxy/internal/gateway"
	"github.com/Yarden-zamir/claude-proxy/internal/install"
	"github.com/Yarden-zamir/claude-proxy/internal/service"
)

func main() {
	version := flag.Bool(deploy.VersionFlag, false, "print the version and kitshn protocol, then exit")
	configPath := flag.String("config", "", "explicit standalone local-router config, instead of provider mode")
	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatal("cannot locate the user home")
	}
	dataDir := flag.String("data-dir", filepath.Join(home, ".local", "share", "t3-claude-proxy"), "local proxy data directory")
	kitshnCLI := flag.String("kitshn", "", "absolute path to the Kitshn CLI")
	installService := flag.Bool("install", false, "install or update this gateway's user service")
	uninstallService := flag.Bool("uninstall", false, "remove the gateway service and restore its original client settings; keep the core")
	role := flag.String("role", "local", "initial machine role: local, client, or publish")
	preferred := flag.String("preferred-machine", "", "initial preferred Kitshn machine ID for a client")
	proxyPort := flag.Int("proxy-port", 0, "existing local CLIProxyAPI port; detected from its config by default")
	listenPort := flag.Int("listen-port", 0, "initial gateway port; defaults depend on its role")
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
	if *configPath == "" || *installService {
		if *kitshnCLI == "" {
			*kitshnCLI, err = exec.LookPath("kitshn")
			if err != nil {
				log.Fatal("Kitshn is not on PATH; pass its absolute path with -kitshn")
			}
		}
		if *installService {
			if err := install.Apply(install.Options{DataDir: *dataDir, KitshnCLI: *kitshnCLI, Role: *role, PreferredMachine: *preferred, ProxyPort: *proxyPort, ListenPort: *listenPort}); err != nil {
				log.Fatal(err)
			}
			log.Print("proxy gateway user service installed")
			return
		}
		runner, err := service.New(*dataDir, *kitshnCLI)
		if err != nil {
			log.Fatal(err)
		}
		if err := runner.Run(ctx); err != nil {
			if errors.Is(err, service.ErrRestart) {
				log.Print("a deploy replaced the gateway; exiting so its supervisor starts the new binary")
				os.Exit(deploy.ExitRestart)
			}
			log.Fatal(err)
		}
		return
	}
	config, err := gateway.ReadConfig(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	handler, err := gateway.New(config)
	if err != nil {
		log.Fatal(err)
	}
	go handler.RunProbes(ctx)
	server := &http.Server{
		Addr: config.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
	}
	finished := make(chan error, 1)
	go func() { finished <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
		<-finished
	case err := <-finished:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}
}
