// Package deploy runs the `claude-proxy.deploy` op: it installs a gateway release of this repository's GitHub
// Releases in place of the running executable. The supervisor (launchd, systemd --user, Task Scheduler) starts the
// new binary once the process exits.
package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Yarden-zamir/claude-proxy/internal/kitshn"
	"github.com/Yarden-zamir/claude-proxy/internal/placement"
)

// OpName is the op that `kitshn deploy` calls for `plugin: { kind: "claude-proxy" }`.
const OpName = "claude-proxy.deploy"

// Repository is the only source of releases. Every request URL is built from it, never taken from the input.
const Repository = "Yarden-zamir/claude-proxy"

// TokenEnv is the env name of the GitHub token (the GitHub secret KITSHN_RELEASE_TOKEN) that reads the releases
// of the private repository.
const TokenEnv = "RELEASE_TOKEN"

// SumsAsset is the release asset that holds the SHA-256 digest of every binary, in `sha256sum` format.
const SumsAsset = "SHA256SUMS.txt"

const (
	apiBase       = "https://api.github.com/repos/" + Repository + "/releases/"
	assetPrefix   = apiBase + "assets/"
	maxBinary     = 128 << 20
	maxSums       = 64 << 10
	maxRelease    = 1 << 20
	defaultLatest = "latest"
	// installTimeout stays below the 10-minute op timeout of the kitshn Worker, so an op that kitshn already
	// failed never swaps the binary afterwards.
	installTimeout = 8 * time.Minute
	smokeTimeout   = 5 * time.Second
)

// VersionFlag makes proxy-gateway print VersionLine and exit 0. A deploy runs the staged binary with it before the swap.
const VersionFlag = "version"

const versionPrefix = "proxy-gateway "

// VersionLine names this build and the kitshn protocol it speaks.
func VersionLine() string {
	revision := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				revision = setting.Value
			}
		}
	}
	return versionPrefix + revision + " kitshn-protocol " + kitshn.Protocol
}

// ExitRestart is the exit code after a deploy. It is not 0, so systemd `Restart=on-failure` and Task Scheduler
// `RestartOnFailure` start the new binary too; launchd `KeepAlive` restarts on any exit.
const ExitRestart = 75

// Input is the input of `claude-proxy.deploy`, as `kitshn deploy` sends it for a `plugin` app.
type Input struct {
	CardID string            `json:"cardId"`
	Config json.RawMessage   `json:"config"`
	Env    map[string]string `json:"env"`
	Backup json.RawMessage   `json:"backup"`
}

// Config is the `plugin.config` of the app in kitshn.config.ts.
type Config struct {
	// Release is "latest" (the default) or the tag `v-<12 hex digits>` of one release, to pin or roll back.
	Release string `json:"release"`
	// Placement, when set, replaces this machine's kitshn placement state (the machine part). Left out, the
	// placement in kitshn stays as it is.
	Placement json.RawMessage `json:"placement"`
}

// Result is the data of a successful deploy.
type Result struct {
	Release string `json:"release"`
	Asset   string `json:"asset"`
	SHA256  string `json:"sha256"`
	// Changed is false when the running binary already is this release; then the gateway does not restart.
	Changed   bool `json:"changed"`
	Placement bool `json:"placement"`
}

// Deployer installs releases over Executable.
type Deployer struct {
	// Executable is the running gateway binary. It must be in BinDir.
	Executable string
	// BinDir is `<data dir>/bin`, where the gateway service runs its binary.
	BinDir string
	// MachineID is this machine's kitshn ID; a placement for it must not route to itself.
	MachineID string
	// GOOS and GOARCH select the release asset.
	GOOS, GOARCH string
	// Transport carries the HTTP requests; nil means http.DefaultTransport.
	Transport http.RoundTripper
	// SetPlacement writes the machine part of the kitshn state.
	SetPlacement func(ctx context.Context, machine json.RawMessage) error
}

// ParseInput decodes and checks the op input before anything changes on the machine.
func ParseInput(raw json.RawMessage, cardID string) (Input, Config, error) {
	// The envelope belongs to kitshn, so a field that a later kitshn adds does not break deploys.
	var input Input
	if err := json.Unmarshal(raw, &input); err != nil {
		return Input{}, Config{}, errors.New("claude-proxy.deploy takes {cardId, config, env, backup}")
	}
	if input.CardID == "" || input.CardID != cardID {
		return Input{}, Config{}, fmt.Errorf("claude-proxy.deploy targets the card %q, which is not this machine's card", input.CardID)
	}
	if len(bytes.TrimSpace(input.Backup)) > 0 && !bytes.Equal(bytes.TrimSpace(input.Backup), []byte("null")) {
		return Input{}, Config{}, errors.New("claude-proxy keeps no app data to back up; remove backup from the recipe")
	}
	var config Config
	if len(bytes.TrimSpace(input.Config)) > 0 && !bytes.Equal(bytes.TrimSpace(input.Config), []byte("null")) {
		if err := strictDecode(input.Config, &config); err != nil {
			return Input{}, Config{}, errors.New("plugin.config of claude-proxy takes only release and placement")
		}
	}
	if config.Release == "" {
		config.Release = defaultLatest
	}
	if config.Release != defaultLatest && !validTag(config.Release) {
		return Input{}, Config{}, fmt.Errorf("release must be %q or a tag v-<12 hex digits>, not %q", defaultLatest, config.Release)
	}
	if len(config.Placement) > 0 {
		if _, err := placement.Parse(placement.Parts{Machine: config.Placement}); err != nil {
			return Input{}, Config{}, fmt.Errorf("plugin.config.placement: %w", err)
		}
	}
	return input, config, nil
}

func strictDecode(raw json.RawMessage, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

func validTag(tag string) bool {
	hexPart, ok := strings.CutPrefix(tag, "v-")
	if !ok || len(hexPart) != 12 {
		return false
	}
	return !strings.ContainsFunc(hexPart, func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') })
}

// AssetName is the release asset of the gateway for one platform, such as `proxy-gateway-linux-amd64`.
func AssetName(goos, goarch string) string {
	name := "proxy-gateway-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// releaseURL is the GitHub API address of a release of Repository.
func releaseURL(release string) string {
	if release == defaultLatest {
		return apiBase + "latest"
	}
	return apiBase + "tags/" + release
}

// CheckAssetURL accepts only the GitHub API address of an asset of Repository.
func CheckAssetURL(raw string) error {
	parsed, err := url.Parse(raw)
	rest, found := strings.CutPrefix(raw, assetPrefix)
	if err != nil || !found || parsed.RawQuery != "" || parsed.Fragment != "" || rest == "" ||
		strings.ContainsFunc(rest, func(c rune) bool { return c < '0' || c > '9' }) {
		return fmt.Errorf("refused the asset address %q: only release assets of %s are installed", raw, Repository)
	}
	return nil
}

// checkRedirect follows GitHub's redirect of an asset to its storage over HTTPS only. Go drops the Authorization
// header on a redirect to another host, so the token never leaves api.github.com.
func checkRedirect(request *http.Request, via []*http.Request) error {
	host := request.URL.Hostname()
	if len(via) >= 5 || request.URL.Scheme != "https" ||
		!(host == "api.github.com" || host == "github.com" || strings.HasSuffix(host, ".githubusercontent.com")) {
		return fmt.Errorf("refused a redirect to %s", withoutQuery(request.URL))
	}
	return nil
}

// Install puts the release of config on this machine. It changes nothing when any check fails, and it writes the
// placement only once the binary is in place; when kitshn refuses the placement, it puts the previous binary back.
func (d *Deployer) Install(ctx context.Context, input Input, config Config) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()
	if err := d.checkExecutable(); err != nil {
		return Result{}, err
	}
	if len(config.Placement) > 0 {
		if d.SetPlacement == nil {
			return Result{}, errors.New("this gateway cannot write its kitshn placement")
		}
		state, err := placement.Parse(placement.Parts{Machine: config.Placement})
		if err == nil {
			err = state.ValidateFor(d.MachineID)
		}
		if err != nil {
			return Result{}, fmt.Errorf("plugin.config.placement: %w", err)
		}
	}
	client := &http.Client{Transport: d.Transport, CheckRedirect: checkRedirect}
	token := strings.TrimSpace(input.Env[TokenEnv])
	release, err := fetchRelease(ctx, client, token, config.Release)
	if err != nil {
		return Result{}, err
	}
	asset := AssetName(d.GOOS, d.GOARCH)
	sumsURL, binaryURL := release.assets[SumsAsset], release.assets[asset]
	if sumsURL == "" || binaryURL == "" {
		return Result{}, fmt.Errorf("the release %s has no %s or no %s", release.tag, SumsAsset, asset)
	}
	var sums bytes.Buffer
	if err := download(ctx, client, token, sumsURL, maxSums, &sums); err != nil {
		return Result{}, err
	}
	want, err := digestOf(sums.String(), asset)
	if err != nil {
		return Result{}, err
	}
	result := Result{Release: release.tag, Asset: asset, SHA256: want}
	running, err := fileDigest(d.Executable)
	if err != nil {
		return Result{}, err
	}
	if running != want {
		staged, err := d.stage(ctx, client, token, binaryURL, want)
		if err != nil {
			return Result{}, err
		}
		defer os.Remove(staged) // A no-op once swap renamed it.
		if err := smokeCheck(ctx, staged); err != nil {
			return Result{}, err
		}
		// The last check before the swap: past it, kitshn may already have failed the op.
		if err := ctx.Err(); err != nil {
			return Result{}, fmt.Errorf("the deploy ran out of time before the swap: %w", err)
		}
		if err := swap(d.Executable, staged); err != nil {
			return Result{}, err
		}
		result.Changed = true
	}
	if len(config.Placement) > 0 {
		if err := d.SetPlacement(ctx, config.Placement); err != nil {
			err = fmt.Errorf("kitshn did not take the placement: %w", err)
			if result.Changed {
				if restoreErr := unswap(d.Executable); restoreErr != nil {
					// The new binary stays; the caller restarts into it.
					return result, errors.Join(err, restoreErr)
				}
			}
			return Result{}, err
		}
		result.Placement = true
	}
	return result, nil
}

// smokeCheck runs the staged binary with -version, so a binary that cannot start on this machine is never swapped in.
func smokeCheck(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "-"+VersionFlag).Output()
	if err == nil && !strings.HasPrefix(string(output), versionPrefix) {
		err = errors.New("it printed no proxy-gateway version")
	}
	if err != nil {
		return fmt.Errorf("the downloaded binary does not start on this machine (-%s): %v", VersionFlag, err)
	}
	return nil
}

// checkExecutable refuses a binary that no gateway service runs, such as `go run`, which would not come back.
func (d *Deployer) checkExecutable() error {
	executable, err := filepath.EvalSymlinks(d.Executable)
	if err != nil {
		return errors.New("cannot locate the running gateway binary")
	}
	binDir, err := filepath.EvalSymlinks(d.BinDir)
	if err != nil || filepath.Dir(executable) != binDir {
		return fmt.Errorf("the gateway runs from %s, not from its service folder %s; install it with -install first", executable, d.BinDir)
	}
	d.Executable = executable
	return nil
}

type release struct {
	tag    string
	assets map[string]string
}

func fetchRelease(ctx context.Context, client *http.Client, token, name string) (release, error) {
	var body bytes.Buffer
	if err := get(ctx, client, token, releaseURL(name), "application/vnd.github+json", maxRelease, &body); err != nil {
		return release{}, err
	}
	var decoded struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"assets"`
	}
	if json.Unmarshal(body.Bytes(), &decoded) != nil || !validTag(decoded.Tag) {
		return release{}, fmt.Errorf("GitHub answered no release %s of %s", name, Repository)
	}
	if name != defaultLatest && decoded.Tag != name {
		return release{}, fmt.Errorf("GitHub answered the release %s for %s", decoded.Tag, name)
	}
	found := release{tag: decoded.Tag, assets: map[string]string{}}
	for _, asset := range decoded.Assets {
		if err := CheckAssetURL(asset.URL); err != nil {
			return release{}, err
		}
		found.assets[asset.Name] = asset.URL
	}
	return found, nil
}

func download(ctx context.Context, client *http.Client, token, assetURL string, limit int64, into io.Writer) error {
	if err := CheckAssetURL(assetURL); err != nil {
		return err
	}
	return get(ctx, client, token, assetURL, "application/octet-stream", limit, into)
}

func get(ctx context.Context, client *http.Client, token, address, accept string, limit int64, into io.Writer) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if parsed, parseErr := url.Parse(urlErr.URL); parseErr == nil {
				urlErr.URL = withoutQuery(parsed)
			} else {
				urlErr.URL = "(an address GitHub redirected to)"
			}
		}
		return fmt.Errorf("cannot reach GitHub releases: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		hint := ""
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusUnauthorized {
			hint = "; the repository is private, so set the GitHub secret KITSHN_" + TokenEnv + " to a token that reads its contents"
		}
		return fmt.Errorf("GitHub answered %d for %s%s", response.StatusCode, withoutQuery(response.Request.URL), hint)
	}
	written, err := io.Copy(into, io.LimitReader(response.Body, limit+1))
	if err != nil {
		return fmt.Errorf("download from GitHub failed: %w", err)
	}
	if written > limit {
		return fmt.Errorf("%s is larger than %d bytes", withoutQuery(request.URL), limit)
	}
	return nil
}

// withoutQuery shows an address without its query, fragment and user: GitHub redirects an asset to a short-lived
// signed storage URL, whose signature must not reach op results or Actions logs.
func withoutQuery(address *url.URL) string {
	if address == nil {
		return "(no address)"
	}
	shown := *address
	shown.RawQuery, shown.ForceQuery, shown.Fragment, shown.RawFragment, shown.User = "", false, "", "", nil
	return shown.String()
}

// digestOf reads the digest of asset from `sha256sum` output (`<hex>  <name>` or `<hex> *<name>`).
func digestOf(sums, asset string) (string, error) {
	found := ""
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != asset {
			continue
		}
		digest := strings.ToLower(fields[0])
		if decoded, err := hex.DecodeString(digest); err != nil || len(decoded) != sha256.Size || found != "" {
			return "", fmt.Errorf("%s names %s with a bad or second digest", SumsAsset, asset)
		}
		found = digest
	}
	if found == "" {
		return "", fmt.Errorf("%s names no %s", SumsAsset, asset)
	}
	return found, nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// stage downloads the binary next to the running one and returns its path once its digest is want.
func (d *Deployer) stage(ctx context.Context, client *http.Client, token, assetURL, want string) (string, error) {
	file, err := os.CreateTemp(filepath.Dir(d.Executable), ".proxy-gateway-deploy-")
	if err != nil {
		return "", err
	}
	path := file.Name()
	hash := sha256.New()
	err = download(ctx, client, token, assetURL, maxBinary, io.MultiWriter(file, hash))
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil && hex.EncodeToString(hash.Sum(nil)) != want {
		err = fmt.Errorf("the downloaded binary does not match its digest in %s", SumsAsset)
	}
	if err == nil {
		err = os.Chmod(path, 0o755)
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// swap renames the running binary to `<name>.previous`, for a rollback, and the staged binary to its name. A running
// binary can be renamed on every platform, but Windows cannot replace it in one rename.
func swap(executable, staged string) error {
	previous := executable + ".previous"
	if err := os.Remove(previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(executable, previous); err != nil {
		return err
	}
	if err := os.Rename(staged, executable); err != nil {
		if restoreErr := os.Rename(previous, executable); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("the gateway binary is at %s; move it back to %s", previous, executable))
		}
		return err
	}
	return nil
}

// unswap puts `<name>.previous` back at its name, over the binary that swap installed.
func unswap(executable string) error {
	if err := os.Rename(executable+".previous", executable); err != nil {
		return fmt.Errorf("the new gateway binary stays in place; the previous one is at %s.previous: %w", executable, err)
	}
	return nil
}
