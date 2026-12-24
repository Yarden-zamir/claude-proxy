// Package coreconfig reads non-secret settings from an existing local pool.
package coreconfig

import (
	"encoding/json"
	"regexp"
	"strconv"
)

var portPattern = regexp.MustCompile(`(?m)^\s*port:\s*([0-9]+)\s*(?:#.*)?$`)

func Port(data []byte) int {
	var config struct{ Port int }
	if json.Unmarshal(data, &config) == nil && config.Port != 0 {
		return config.Port
	}
	match := portPattern.FindSubmatch(data)
	if len(match) == 2 {
		port, _ := strconv.Atoi(string(match[1]))
		return port
	}
	return 0
}
