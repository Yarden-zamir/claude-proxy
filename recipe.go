package recipe

import (
	_ "embed"
	"encoding/json"
	"errors"
)

//go:embed recipe.json
var source []byte

type Platform struct {
	Supervisor  string `json:"supervisor"`
	Service     string `json:"service"`
	CoreService string `json:"coreService"`
	Suffix      string `json:"suffix"`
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
}

func Load() (Manifest, error) {
	var manifest Manifest
	if json.Unmarshal(source, &manifest) != nil || manifest.Version != 1 {
		return Manifest{}, errors.New("unsupported proxy installation recipe")
	}
	return manifest, nil
}
