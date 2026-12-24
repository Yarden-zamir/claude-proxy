package coreupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	recipe "github.com/Yarden-zamir/claude-proxy"
)

type answer func(*http.Request) (*http.Response, error)

func (f answer) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// script is a core that prints its version and accepts a config when accepts is "0".
func script(version, accepts string) string {
	return "#!/bin/sh\n[ \"$1\" = -check-config ] && exit " + accepts + "\necho 'CLIProxyAPI Version: " + version + ", Commit: x'\nexit 2\n"
}

func pack(t *testing.T, body string) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for name, text := range map[string]string{"README.md": "x", "cli-proxy-api": body} {
		_ = archive.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(text)), Typeflag: tar.TypeReg})
		_, _ = archive.Write([]byte(text))
	}
	if err := errors.Join(archive.Close(), zipped.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func fixture(t *testing.T, next string) (*Updater, *[]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake core is a shell script")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cli-proxy-api")
	if err := os.WriteFile(path, []byte(script("1.0.0", "0")), 0755); err != nil {
		t.Fatal(err)
	}
	archive := pack(t, next)
	sum := sha256.Sum256(archive)
	started := &[]string{}
	return &Updater{
		Version: "2.0.0", Checksums: hex.EncodeToString(sum[:]) + "  CLIProxyAPI_2.0.0_linux_aarch64.tar.gz\n",
		Path: path, Config: "config.yaml", GOOS: "linux", GOARCH: "arm64", Patience: time.Second,
		Transport: answer(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != releases+"v2.0.0/CLIProxyAPI_2.0.0_linux_aarch64.tar.gz" {
				t.Errorf("downloaded %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(archive)), Request: r}, nil
		}),
		Idle: func(context.Context) (func(), error) { return func() {}, nil },
		Restart: func() error {
			running, err := version(context.Background(), path)
			*started = append(*started, running)
			return err
		},
		Answers: func(context.Context) bool { return true },
	}, started
}

func files(t *testing.T, u *Updater) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(u.Path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return strings.Join(names, " ")
}

func TestUpdatesOnceAndKeepsThePreviousCore(t *testing.T) {
	u, started := fixture(t, script("2.0.0", "0"))
	if err := os.WriteFile(filepath.Join(filepath.Dir(u.Path), ".update-1"), nil, 0755); err != nil { // A broken download.
		t.Fatal(err)
	}
	if got, err := u.Update(context.Background()); err != nil || got != "2.0.0" {
		t.Fatalf("%q %v", got, err)
	}
	if got := files(t, u); got != "cli-proxy-api cli-proxy-api.previous" {
		t.Fatalf("files: %s", got)
	}
	if got, err := u.Update(context.Background()); err != nil || got != "" || strings.Join(*started, " ") != "2.0.0" {
		t.Fatalf("a second update did something: %q %v, started %v", got, err, *started)
	}
}

func TestAFailedUpdateLeavesTheOldCoreRunning(t *testing.T) {
	for name, test := range map[string]struct {
		next     string
		change   func(*Updater)
		restarts string
	}{
		"checksum":      {script("2.0.0", "0"), func(u *Updater) { u.Checksums = strings.Replace(u.Checksums, u.Checksums[:4], "0000", 1) }, ""},
		"no checksum":   {script("2.0.0", "0"), func(u *Updater) { u.GOARCH = "riscv64" }, ""},
		"wrong version": {script("3.0.0", "0"), func(*Updater) {}, ""},
		"config":        {script("2.0.0", "1"), func(*Updater) {}, ""},
		"offline": {script("2.0.0", "0"), func(u *Updater) {
			u.Transport = answer(func(*http.Request) (*http.Response, error) { return nil, errors.New("no") })
		}, ""},
		"never idle": {script("2.0.0", "0"), func(u *Updater) {
			u.Idle = func(context.Context) (func(), error) { return nil, context.Canceled }
		}, ""},
		"does not answer": {script("2.0.0", "0"), func(u *Updater) {
			u.Patience = time.Second
			u.Answers = func(ctx context.Context) bool {
				running, _ := version(context.Background(), u.Path)
				return running == "1.0.0"
			}
		}, "2.0.0 1.0.0"},
	} {
		u, started := fixture(t, test.next)
		test.change(u)
		got, err := u.Update(context.Background())
		running, _ := version(context.Background(), u.Path)
		if err == nil || got != "" || running != "1.0.0" || files(t, u) != "cli-proxy-api" || strings.Join(*started, " ") != test.restarts {
			t.Errorf("%s: %q %v, runs %s, started %v, files %s", name, got, err, running, *started, files(t, u))
		}
	}
}

// A gateway that ends during the swap leaves these states behind.
func TestTheNextStartFinishesABrokenUpdate(t *testing.T) {
	old, next := script("1.0.0", "0"), script("2.0.0", "0")
	for name, test := range map[string]struct {
		core, previous string
		works          bool
		runs           string
		fails          bool
	}{
		"before the swap":   {old, "", true, "2.0.0", false},
		"between renames":   {"", old, true, "1.0.0", true},
		"new core answers":  {next, old, true, "2.0.0", false},
		"new core is stuck": {next, old, false, "1.0.0", true},
	} {
		u, _ := fixture(t, next)
		u.Patience = time.Second
		u.Answers = func(context.Context) bool {
			running, _ := version(context.Background(), u.Path)
			return test.works || running == "1.0.0"
		}
		_ = os.Remove(u.Path)
		for path, text := range map[string]string{u.Path: test.core, u.Path + ".previous": test.previous, u.mark(): "2.0.0"} {
			if text != "" {
				if err := os.WriteFile(path, []byte(text), 0755); err != nil {
					t.Fatal(err)
				}
			}
		}
		_, err := u.Update(context.Background())
		running, _ := version(context.Background(), u.Path)
		if (err != nil) != test.fails || running != test.runs || strings.Contains(files(t, u), "unproven") {
			t.Errorf("%s: %v, runs %q, files %s", name, err, running, files(t, u))
		}
	}
}

func TestTheRecipeHasAChecksumForEveryBuild(t *testing.T) {
	manifest, err := recipe.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range [][2]string{{"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}} {
		if name := archiveName(manifest.Core.Version, target[0], target[1]); !slices.Contains(strings.Fields(recipe.Checksums), name) {
			t.Errorf("no checksum of %s", name)
		}
	}
}
