package recipe

import (
	_ "embed"
	"encoding/json"
	"errors"
)

//go:embed recipe.json
var source []byte

// Checksums are the SHA-256 hashes of the archives of the core version in recipe.json, in `sha256sum` format.
//
//go:embed third_party/cliproxyapi/checksums.txt
var Checksums string

type Platform struct {
	Supervisor  string `json:"supervisor"`
	Service     string `json:"service"`
	CoreService string `json:"coreService"`
	Suffix      string `json:"suffix"`
}

// Provider is everything this package knows about one kind of account. CLIProxyAPI runs the sign-in, the refresh and
// the calls of every provider the same way, so a new provider is one entry here and no code.
type Provider struct {
	// ID is CLIProxyAPI's name of the provider, and the account slot of the kitshn card.
	ID    string `json:"id"`
	Label string `json:"label"`
	// SignIn is the only https origin that a sign-in link of this provider may open.
	SignIn string `json:"signIn"`
	// Limits names the response headers that carry the usage of an account. A provider without them shows no usage.
	Limits []Limit `json:"limits"`
}

type Limit struct {
	Label string `json:"label"`
	Used  string `json:"used"`
	// Full is the value of Used at which the limit is reached.
	Full   float64 `json:"full"`
	Resets string  `json:"resets"`
}

type Manifest struct {
	Version int `json:"version"`
	Core    struct {
		Version    string   `json:"version"`
		Executable string   `json:"executable"`
		Config     string   `json:"config"`
		Arguments  []string `json:"arguments"`
	} `json:"core"`
	Gateway struct {
		Executable string   `json:"executable"`
		Arguments  []string `json:"arguments"`
	} `json:"gateway"`
	Platforms map[string]Platform `json:"platforms"`
	Providers []Provider          `json:"providers"`
}

func Load() (Manifest, error) {
	var manifest Manifest
	if json.Unmarshal(source, &manifest) != nil || manifest.Version != 1 {
		return Manifest{}, errors.New("unsupported proxy installation recipe")
	}
	return manifest, nil
}

// Providers returns the provider table. The recipe is embedded and a test checks it, so it always loads.
func Providers() []Provider {
	manifest, err := Load()
	if err != nil {
		panic(err)
	}
	return manifest.Providers
}

func FindProvider(id string) (Provider, bool) {
	for _, provider := range Providers() {
		if provider.ID == id {
			return provider, true
		}
	}
	return Provider{}, false
}
