package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/gateway"
)

func main() {
	defaultConfig := ""
	if data := os.Getenv("KITSHN_DATA_DIR"); data != "" {
		defaultConfig = filepath.Join(data, "gateway.json")
	}
	configPath := flag.String("config", defaultConfig, "path to a local gateway configuration file")
	flag.Parse()
	if *configPath == "" {
		log.Fatal("-config is required")
	}
	config, err := gateway.ReadConfig(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	handler, err := gateway.New(config)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
