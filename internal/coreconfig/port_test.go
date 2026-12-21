package coreconfig

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestAuthDirResolution(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(home, ".local", "share", "t3-claude-proxy")

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "default when absent",
			raw:  "server:\n  port: 8317\n",
			want: filepath.Join(dataDir, "auth"),
		},
		{
			name: "nested oauth auth-dir quoted",
			raw:  "oauth:\n  auth-dir: " + strconv.Quote(filepath.Join(home, "claude auth")) + "\n",
			want: filepath.Join(home, "claude auth"),
		},
		{
			name: "top-level tilde with comment",
			raw:  "auth-dir: ~/custom-auth # comment\n",
			want: filepath.Join(home, "custom-auth"),
		},
		{
			name: "relative path resolved against dataDir",
			raw:  "oauth:\n  auth-dir: 'my-auth'\n",
			want: filepath.Join(dataDir, "my-auth"),
		},
		{
			name: "json config",
			raw:  `{"oauth":{"auth-dir":"json-auth"}}`,
			want: filepath.Join(dataDir, "json-auth"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := AuthDir([]byte(tc.raw), dataDir); got != tc.want {
				t.Fatalf("AuthDir() = %q, want %q", got, tc.want)
			}
		})
	}
}
