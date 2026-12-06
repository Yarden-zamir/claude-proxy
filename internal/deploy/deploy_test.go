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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const tag = "v-0123456789ab"

// fakeGitHub answers the GitHub API for one release, as a RoundTripper, so the real addresses go through the checks.
type fakeGitHub struct {
	mu       sync.Mutex
	release  map[string]any
	files    map[string][]byte // by asset id
	storage  string            // redirect host for asset bytes; "" serves them directly
	signed   string            // query of the storage redirect, like GitHub's short-lived signature
	broken   error             // when set, the storage host fails with it
	status   int               // when set, the storage host answers it
	requests []*http.Request
}

func newFakeGitHub(binary []byte, sums string) *fakeGitHub {
	asset := AssetName("linux", "amd64")
	return &fakeGitHub{
		release: map[string]any{"tag_name": tag, "assets": []map[string]any{
			{"name": SumsAsset, "url": assetPrefix + "1"},
			{"name": asset, "url": assetPrefix + "2"},
		}},
		files:   map[string][]byte{"1": []byte(sums), "2": binary},
		storage: "release-assets.githubusercontent.com",
	}
}

func (f *fakeGitHub) RoundTrip(request *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.requests = append(f.requests, request)
	f.mu.Unlock()
	respond := func(status int, body []byte, header http.Header) (*http.Response, error) {
		if header == nil {
			header = http.Header{}
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	}
	address := request.URL.String()
	switch {
	case address == apiBase+"latest" || address == apiBase+"tags/"+tag:
		body, _ := json.Marshal(f.release)
		return respond(http.StatusOK, body, nil)
	case strings.HasPrefix(address, assetPrefix):
		id := strings.TrimPrefix(address, assetPrefix)
		if f.storage != "" {
			location := "https://" + f.storage + "/asset/" + id
			if f.signed != "" {
				location += "?" + f.signed
			}
			return respond(http.StatusFound, nil, http.Header{"Location": {location}})
		}
		return respond(http.StatusOK, f.files[id], nil)
	case request.URL.Host == f.storage && strings.HasPrefix(request.URL.Path, "/asset/"):
		if f.broken != nil {
			return nil, f.broken
		}
		if f.status != 0 {
			return respond(f.status, nil, nil)
		}
		return respond(http.StatusOK, f.files[strings.TrimPrefix(request.URL.Path, "/asset/")], nil)
	}
	return respond(http.StatusNotFound, nil, nil)
}

// startsHere skips a test whose fake release binary, a shell script, must pass the smoke check: Windows cannot run it.
func startsHere(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake release binary is a shell script")
	}
}

// gateway is a release binary that passes the smoke check where startsHere holds: it prints a proxy-gateway version.
func gateway(name string) []byte {
	return []byte("#!/bin/sh\necho 'proxy-gateway " + name + " kitshn-protocol 4.0.0'\n")
}

func sumsFor(binary []byte) string { return digest(binary) + "  " + AssetName("linux", "amd64") + "\n" }

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// installed makes a data dir whose bin folder holds the running binary.
func installed(t *testing.T, running []byte) (*Deployer, string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(bin, "proxy-gateway-v3")
	if err := os.WriteFile(executable, running, 0o755); err != nil {
		t.Fatal(err)
	}
	return &Deployer{Executable: executable, BinDir: bin, GOOS: "linux", GOARCH: "amd64"}, executable
}

func input(t *testing.T, config string) (Input, Config) {
	t.Helper()
	raw := fmt.Sprintf(`{"cardId":"card-1","config":%s,"env":{"RELEASE_TOKEN":"synthetic-token"}}`, config)
	in, cfg, err := ParseInput(json.RawMessage(raw), "card-1")
	if err != nil {
		t.Fatal(err)
	}
	return in, cfg
}

func binFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestInstallSwapsInAVerifiedReleaseAndKeepsThePrevious(t *testing.T) {
	startsHere(t)
	next := gateway("new")
	github := newFakeGitHub(next, sumsFor(next)+strings.Repeat("0", 64)+"  other\n")
	d, executable := installed(t, []byte("old gateway"))
	d.Transport = github
	in, cfg := input(t, `{"release":"`+tag+`"}`)

	result, err := d.Install(context.Background(), in, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Changed || result.Release != tag || result.SHA256 != digest(next) || result.Placement {
		t.Fatalf("unexpected result %+v", result)
	}
	if got, _ := os.ReadFile(executable); !bytes.Equal(got, next) {
		t.Fatalf("the service path holds %q", got)
	}
	if got, _ := os.ReadFile(executable + ".previous"); string(got) != "old gateway" {
		t.Fatalf("the previous binary was not kept: %q", got)
	}
	if names := binFiles(t, d.BinDir); len(names) != 2 {
		t.Fatalf("a staged file was left behind: %v", names)
	}
	for _, request := range github.requests {
		token := request.Header.Get("Authorization")
		if request.URL.Host == "api.github.com" && token != "Bearer synthetic-token" {
			t.Fatalf("the API request carried no token: %s", request.URL)
		}
		if request.URL.Host != "api.github.com" && token != "" {
			t.Fatalf("the token went to %s", request.URL.Host)
		}
	}
}

func TestInstallLeavesTheMachineAloneWhenAnyCheckFails(t *testing.T) {
	next := gateway("new")
	good := sumsFor(next)
	for _, test := range []struct {
		name  string
		setup func(*fakeGitHub)
		want  string
	}{
		{"bad checksum", func(f *fakeGitHub) {
			f.files["1"] = []byte(digest([]byte("other")) + "  " + AssetName("linux", "amd64"))
		}, "does not match"},
		{"no checksum line", func(f *fakeGitHub) { f.files["1"] = []byte(digest(next) + "  proxy-gateway-darwin-arm64") }, "names no"},
		{"two checksum lines", func(f *fakeGitHub) { f.files["1"] = []byte(good + good) }, "second digest"},
		{"asset of another repository", func(f *fakeGitHub) {
			f.release["assets"] = []map[string]any{{"name": SumsAsset, "url": "https://api.github.com/repos/someone/else/releases/assets/1"}}
		}, "refused the asset address"},
		{"asset on another host", func(f *fakeGitHub) {
			f.release["assets"] = []map[string]any{{"name": SumsAsset, "url": "https://evil.example/repos/" + Repository + "/releases/assets/1"}}
		}, "refused the asset address"},
		{"redirect off GitHub", func(f *fakeGitHub) { f.storage = "evil.example" }, "refused a redirect"},
		{"binary that does not start", func(f *fakeGitHub) {
			broken := []byte("#!/bin/sh\nexit 1\n")
			f.files["2"], f.files["1"] = broken, []byte(sumsFor(broken))
		}, "does not start"},
		{"another tag answered", func(f *fakeGitHub) { f.release["tag_name"] = "v-ffffffffffff" }, "answered the release"},
		{"missing asset", func(f *fakeGitHub) {
			f.release["assets"] = []map[string]any{{"name": SumsAsset, "url": assetPrefix + "1"}}
		}, "has no"},
	} {
		t.Run(test.name, func(t *testing.T) {
			github := newFakeGitHub(next, good)
			test.setup(github)
			d, executable := installed(t, []byte("old gateway"))
			d.Transport = github
			d.SetPlacement = func(context.Context, json.RawMessage) error {
				t.Fatal("placement changed on a failed deploy")
				return nil
			}
			in, cfg := input(t, `{"release":"`+tag+`","placement":{"enabled":true,"role":"local"}}`)
			_, err := d.Install(context.Background(), in, cfg)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %v, want %q", err, test.want)
			}
			if got, _ := os.ReadFile(executable); string(got) != "old gateway" {
				t.Fatal("a failed deploy replaced the binary")
			}
			if names := binFiles(t, d.BinDir); len(names) != 1 {
				t.Fatalf("a failed deploy left files: %v", names)
			}
		})
	}
}

func TestInstallOfTheRunningReleaseOnlyAppliesPlacement(t *testing.T) {
	running := []byte("same gateway")
	github := newFakeGitHub(running, digest(running)+" *"+AssetName("linux", "amd64")+"\n")
	d, _ := installed(t, running)
	d.Transport = github
	var placed json.RawMessage
	d.SetPlacement = func(_ context.Context, machine json.RawMessage) error { placed = machine; return nil }
	in, cfg := input(t, `{"placement":{"enabled":true,"role":"publish"}}`)
	result, err := d.Install(context.Background(), in, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed || !result.Placement || cfg.Release != "latest" {
		t.Fatalf("unexpected result %+v for config %+v", result, cfg)
	}
	if !json.Valid(placed) || !strings.Contains(string(placed), `"publish"`) {
		t.Fatalf("placement not passed on: %s", placed)
	}
	for _, request := range github.requests {
		if strings.HasSuffix(request.URL.Path, "/2") {
			t.Fatal("downloaded the binary that already runs")
		}
	}
}

func TestInstallRefusesABinaryOutsideItsServiceFolder(t *testing.T) {
	d, _ := installed(t, []byte("old"))
	d.Executable = filepath.Join(t.TempDir(), "go-build-gateway")
	if err := os.WriteFile(d.Executable, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	d.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("no request expected") })
	in, cfg := input(t, `null`)
	if _, err := d.Install(context.Background(), in, cfg); err == nil || !strings.Contains(err.Error(), "service folder") {
		t.Fatalf("error %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseInputRejectsWhatItCannotHonour(t *testing.T) {
	for _, test := range []struct{ name, raw, want string }{
		{"another card", `{"cardId":"card-2","config":null,"env":{}}`, "not this machine's card"},
		{"url in config", `{"cardId":"card-1","config":{"url":"https://evil.example/gw"},"env":{}}`, "only release and placement"},
		{"bad tag", `{"cardId":"card-1","config":{"release":"../../x"},"env":{}}`, "release must be"},
		{"backup", `{"cardId":"card-1","config":null,"env":{},"backup":{"paths":["a"]}}`, "no app data"},
		{"bad placement", `{"cardId":"card-1","config":{"placement":{"role":"client"}},"env":{}}`, "preferred machine"},
		{"not an object", `[]`, "takes {cardId"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := ParseInput(json.RawMessage(test.raw), "card-1"); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %v, want %q", err, test.want)
			}
		})
	}
}

func TestCheckAssetURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		assetPrefix + "123":     true,
		assetPrefix:             false,
		assetPrefix + "123?x=1": false,
		assetPrefix + "../../other/releases/assets/1":                                    false,
		"http://api.github.com/repos/" + Repository + "/releases/assets/1":               false,
		"https://github.com/" + Repository + "/releases/download/" + tag + "/x":          false,
		"https://api.github.com/repos/" + Repository + "-fork/releases/assets/1":         false,
		"https://api.github.com.evil.example/repos/" + Repository + "/releases/assets/1": false,
	} {
		if err := CheckAssetURL(raw); (err == nil) != ok {
			t.Errorf("CheckAssetURL(%q) = %v, want ok %v", raw, err, ok)
		}
	}
}

func TestInstallChecksPlacementBeforeAnyDownload(t *testing.T) {
	d, executable := installed(t, []byte("old gateway"))
	d.MachineID = "machine-1"
	d.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("no request expected") })
	d.SetPlacement = func(context.Context, json.RawMessage) error {
		t.Fatal("wrote a placement that routes to its own machine")
		return nil
	}
	in, cfg := input(t, `{"placement":{"enabled":true,"role":"client","preferredMachine":"machine-1"}}`)
	if _, err := d.Install(context.Background(), in, cfg); err == nil || !strings.Contains(err.Error(), "its own machine") {
		t.Fatalf("error %v", err)
	}
	if got, _ := os.ReadFile(executable); string(got) != "old gateway" {
		t.Fatal("the binary changed")
	}
}

func TestInstallPutsThePreviousBinaryBackWhenKitshnRefusesThePlacement(t *testing.T) {
	startsHere(t)
	next := gateway("new")
	d, executable := installed(t, []byte("old gateway"))
	d.Transport = newFakeGitHub(next, sumsFor(next))
	d.SetPlacement = func(context.Context, json.RawMessage) error {
		if got, _ := os.ReadFile(executable); !bytes.Equal(got, next) {
			t.Fatal("placement was written before the swap")
		}
		return errors.New("refused")
	}
	in, cfg := input(t, `{"placement":{"enabled":true,"role":"local"}}`)
	result, err := d.Install(context.Background(), in, cfg)
	if err == nil || result.Changed {
		t.Fatalf("result %+v, error %v", result, err)
	}
	if got, _ := os.ReadFile(executable); string(got) != "old gateway" {
		t.Fatalf("the previous binary is not back: %q", got)
	}
	if names := binFiles(t, d.BinDir); len(names) != 1 {
		t.Fatalf("files left behind: %v", names)
	}
}

func TestDownloadErrorsHideTheSignedStorageQuery(t *testing.T) {
	next := gateway("new")
	for name, setup := range map[string]func(*fakeGitHub){
		"storage fails":   func(f *fakeGitHub) { f.broken = errors.New("connection reset") },
		"storage answers": func(f *fakeGitHub) { f.status = http.StatusForbidden },
		"redirect off GitHub": func(f *fakeGitHub) {
			f.storage = "evil.example"
		},
	} {
		t.Run(name, func(t *testing.T) {
			github := newFakeGitHub(next, sumsFor(next))
			github.signed = "X-Amz-Signature=secret-signature&sig=secret-signature"
			setup(github)
			d, _ := installed(t, []byte("old gateway"))
			d.Transport = github
			in, cfg := input(t, `null`)
			_, err := d.Install(context.Background(), in, cfg)
			if err == nil {
				t.Fatal("the deploy passed")
			}
			if strings.Contains(err.Error(), "secret-signature") || !strings.Contains(err.Error(), "/asset/1") {
				t.Fatalf("error %q", err)
			}
		})
	}
}
