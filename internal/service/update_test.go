package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	recipe "github.com/Yarden-zamir/claude-proxy"
	"github.com/Yarden-zamir/claude-proxy/internal/core"
)

// deafCore has its management API off until a restart that helps.
type deafCore struct {
	memoryCore
	off atomic.Bool
}

func (d *deafCore) state() error {
	if d.off.Load() {
		return core.ErrOff
	}
	return nil
}
func (d *deafCore) Accounts(context.Context) ([]core.Account, error) { return nil, d.state() }
func (d *deafCore) Running(context.Context) (int, error)             { return 0, d.state() }

func TestACoreThatMissedItsKeyRestartsOnceAndOnlyBetweenCalls(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake core is a shell script")
	}
	manifest, err := recipe.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []bool{true, false} {
		dir := t.TempDir()
		binary := filepath.Join(dir, "bin", "cli-proxy-api")
		if err := os.MkdirAll(filepath.Dir(binary), 0700); err != nil {
			t.Fatal(err)
		}
		script := fmt.Sprintf("#!/bin/sh\necho 'CLIProxyAPI Version: %s, Commit: x'\nexit 2\n", manifest.Core.Version)
		if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		fake := &deafCore{}
		fake.off.Store(off)
		var restarts atomic.Int32
		s := &Service{dataDir: dir, core: fake, issueTrigger: make(chan struct{}, 1), RestartCore: func() error {
			restarts.Add(1)
			fake.off.Store(false)
			return nil
		}}
		s.calls.RLock() // A model call runs.
		done := make(chan struct{})
		go func() { defer close(done); s.updateCore(context.Background()) }()
		time.Sleep(300 * time.Millisecond)
		if restarts.Load() != 0 {
			t.Error("the restart cut a running call")
		}
		s.calls.RUnlock()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("the update never ended")
		}
		want := int32(0)
		if off {
			want = 1
		}
		if restarts.Load() != want || s.coreProblem.Load() != nil || errors.Is(fake.state(), core.ErrOff) {
			t.Errorf("off=%v: %d restarts, problem %v", off, restarts.Load(), s.coreProblem.Load())
		}
	}
}
