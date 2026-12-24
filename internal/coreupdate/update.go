// Package coreupdate installs the CLIProxyAPI version of recipe.json over the installed one.
package coreupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	recipe "github.com/Yarden-zamir/claude-proxy"
)

const (
	releases   = "https://github.com/router-for-me/CLIProxyAPI/releases/download/"
	maxArchive = 128 << 20
	maxBinary  = 512 << 20
)

type Updater struct {
	Version   string
	Checksums string
	// Path is the installed binary, and Config its config file.
	Path, Config string
	GOOS, GOARCH string
	Transport    http.RoundTripper
	// Idle waits for a moment without calls and holds new ones back until release.
	Idle func(ctx context.Context) (release func(), err error)
	// Restart starts the binary at Path. Answers reports whether it serves.
	Restart func() error
	Answers func(ctx context.Context) bool
	// Patience is how long a new core may take to answer.
	Patience time.Duration
}

func New(dataDir string) (*Updater, error) {
	manifest, err := recipe.Load()
	if err != nil {
		return nil, err
	}
	name := strings.ReplaceAll(manifest.Core.Executable, "{suffix}", manifest.Platforms[runtime.GOOS].Suffix)
	return &Updater{
		Version: manifest.Core.Version, Checksums: recipe.Checksums,
		Path: filepath.Join(dataDir, filepath.FromSlash(name)), Config: filepath.Join(dataDir, manifest.Core.Config),
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Patience: 30 * time.Second,
	}, nil
}

// Update returns the version that it installed, or "" when the core has it already. After a failure, the old core
// runs again.
func (u *Updater) Update(ctx context.Context) (string, error) {
	if err := u.recover(ctx); err != nil {
		return "", err
	}
	installed, err := version(ctx, u.Path)
	if err != nil {
		return "", err
	}
	if installed == u.Version {
		return "", nil
	}
	staged, err := u.stage(ctx)
	if err != nil {
		return "", err
	}
	defer os.Remove(staged) // Does nothing once the file has its new name.
	if got, err := version(ctx, staged); err != nil || got != u.Version {
		return "", fmt.Errorf("the downloaded CLIProxyAPI does not start as version %s", u.Version)
	}
	if err := exec.CommandContext(ctx, staged, "-check-config", "-config", u.Config).Run(); err != nil {
		return "", fmt.Errorf("CLIProxyAPI %s does not accept the config of this machine", u.Version)
	}
	release, err := u.Idle(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	// From here on, a shutdown of the gateway must not leave a half-finished change.
	ctx = context.WithoutCancel(ctx)
	previous := u.Path + ".previous"
	if err := os.Remove(previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// The mark stays until the new core has answered, so the next start can finish what a crash interrupts.
	if err := os.WriteFile(u.mark(), []byte(u.Version+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(u.Path, previous); err != nil {
		return "", errors.Join(err, os.Remove(u.mark()))
	}
	err = os.Rename(staged, u.Path)
	if err == nil {
		err = u.start(ctx)
	}
	if err == nil {
		return u.Version, os.Remove(u.mark())
	}
	return "", errors.Join(fmt.Errorf("CLIProxyAPI %s did not work here: %w", u.Version, err), u.rollBack(ctx))
}

// Reload restarts the installed core, so that it reads its config again.
func (u *Updater) Reload(ctx context.Context) error {
	release, err := u.Idle(ctx)
	if err != nil {
		return err
	}
	defer release()
	return u.start(context.WithoutCancel(ctx))
}

func (u *Updater) mark() string { return u.Path + ".unproven" }

// recover finishes an update that ended with the process: it keeps a new core that answers, and otherwise puts the
// previous one back.
func (u *Updater) recover(ctx context.Context) error {
	if _, err := os.Stat(u.mark()); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := os.Stat(u.Path + ".previous"); errors.Is(err, os.ErrNotExist) {
		return os.Remove(u.mark()) // Nothing was moved yet, or the previous core is back already.
	}
	release, err := u.Idle(ctx)
	if err != nil {
		return err
	}
	defer release()
	ctx = context.WithoutCancel(ctx)
	if _, err := os.Stat(u.Path); err == nil && u.start(ctx) == nil {
		return os.Remove(u.mark())
	}
	return errors.Join(errors.New("an update of CLIProxyAPI broke off; the previous version is back"), u.rollBack(ctx))
}

func (u *Updater) rollBack(ctx context.Context) error {
	failed := u.Path + ".failed"
	_ = os.Remove(failed)
	_ = os.Rename(u.Path, failed) // Windows cannot rename over a binary that still runs.
	if err := os.Rename(u.Path+".previous", u.Path); err != nil {
		return fmt.Errorf("the previous version is at %s.previous: %w", u.Path, err)
	}
	if err := u.start(ctx); err != nil {
		return fmt.Errorf("the previous version is back but %w", err)
	}
	_ = os.Remove(failed)
	return os.Remove(u.mark())
}

func (u *Updater) start(ctx context.Context) error {
	if err := u.Restart(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, u.Patience)
	defer cancel()
	for !u.Answers(ctx) || ctx.Err() != nil {
		select {
		case <-ctx.Done():
			return errors.New("it does not answer")
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil
}

var versionLine = regexp.MustCompile(`CLIProxyAPI Version: v?([0-9A-Za-z.-]+)`)

// version reads the first line that the core prints with -help.
func version(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "-help").CombinedOutput()
	if match := versionLine.FindSubmatch(output); match != nil {
		return string(match[1]), nil
	}
	return "", fmt.Errorf("cannot read the version of the installed CLIProxyAPI: %v", err)
}

func archiveName(version, goos, goarch string) string {
	extension := ".tar.gz"
	if goos == "windows" {
		extension = ".zip"
	}
	if goarch == "arm64" {
		goarch = "aarch64"
	}
	return "CLIProxyAPI_" + version + "_" + goos + "_" + goarch + extension
}

// stage puts the checked binary next to the installed one.
func (u *Updater) stage(ctx context.Context) (string, error) {
	name := archiveName(u.Version, u.GOOS, u.GOARCH)
	want := ""
	for _, line := range strings.Split(u.Checksums, "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == name {
			want = fields[0]
		}
	}
	if want == "" {
		return "", fmt.Errorf("the recipe has no checksum of %s", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	archive, err := u.download(ctx, releases+"v"+u.Version+"/"+name)
	if err != nil {
		return "", err
	}
	if sum := sha256.Sum256(archive); hex.EncodeToString(sum[:]) != want {
		return "", fmt.Errorf("%s does not match its checksum in the recipe", name)
	}
	binary, err := unpack(archive, filepath.Base(u.Path), u.GOOS == "windows")
	if err != nil {
		return "", err
	}
	defer binary.Close()
	// A gateway that ended during an update leaves its download behind.
	if old, err := filepath.Glob(filepath.Join(filepath.Dir(u.Path), ".update-*")); err == nil {
		for _, path := range old {
			_ = os.Remove(path)
		}
	}
	// The name keeps .exe on Windows, which starts no other file.
	file, err := os.CreateTemp(filepath.Dir(u.Path), ".update-*"+filepath.Ext(u.Path))
	if err != nil {
		return "", err
	}
	written, err := io.Copy(file, io.LimitReader(binary, maxBinary+1))
	if err == nil && written > maxBinary {
		err = errors.New("the CLIProxyAPI binary is too large")
	}
	if err = errors.Join(err, file.Chmod(0o755), file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

func (u *Updater) download(ctx context.Context, address string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: u.Transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 || next.URL.Scheme != "https" {
			return errors.New("refused a redirect")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("cannot download CLIProxyAPI from GitHub")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %d for %s", response.StatusCode, address)
	}
	archive, err := io.ReadAll(io.LimitReader(response.Body, maxArchive+1))
	if err != nil || len(archive) > maxArchive {
		return nil, errors.New("the download of CLIProxyAPI broke off or is too large")
	}
	return archive, nil
}

// unpack opens the one file called name in the root of the archive. No other path of it reaches the disk.
func unpack(archive []byte, name string, zipped bool) (io.ReadCloser, error) {
	missing := fmt.Errorf("the archive holds no %s", name)
	if zipped {
		reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, file := range reader.File {
			if file.Name == name {
				return file.Open()
			}
		}
		return nil, missing
	}
	unzipped, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	reader := tar.NewReader(unzipped)
	for {
		header, err := reader.Next()
		if err != nil {
			return nil, missing
		}
		if strings.TrimPrefix(header.Name, "./") == name && header.Typeflag == tar.TypeReg {
			return io.NopCloser(reader), nil
		}
	}
}
