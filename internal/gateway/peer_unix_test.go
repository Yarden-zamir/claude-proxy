//go:build linux || darwin

package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonIdentityUsesTheSamePrecedenceAsKitshn(t *testing.T) {
	for _, c := range []struct {
		path, env, folder string
		uid, folderUID    uint32
	}{
		{"/private/provider/link.sock", "", "", 501, 0},
		{"/private/provider/link.sock", "1234", "", 1234, 0},
		{"/tmp/kitshn-1234/link.sock", "", "/tmp/kitshn-1234", 1234, 1234},
		{"/tmp/kitshn-1234/link.sock", "2", "/tmp/kitshn-1234", 2, 1234},
		{"/run/user/1001/kitshn/link.sock", "", "/run/user/1001/kitshn", 1001, 1001},
	} {
		uid, folder, folderUID, err := expectedLinkUID(c.path, c.env, 501)
		if err != nil || uid != c.uid || folder != c.folder || folderUID != c.folderUID {
			t.Fatalf("wrong daemon identity for %s: %d %s %d, %v", c.path, uid, folder, folderUID, err)
		}
	}
	for _, invalid := range []string{"-1", "+1", " 123", "name", "4294967296"} {
		if _, _, _, err := expectedLinkUID("/private/provider/link.sock", invalid, 501); err == nil {
			t.Fatalf("accepted invalid UID override %q", invalid)
		}
	}
}

func TestSharedFolderMustBeProtectedAndOwnedByTheNamedDaemon(t *testing.T) {
	folder := t.TempDir()
	uid := uint32(os.Getuid())
	if err := trustedLinkFolder(folder, uid); err != nil {
		t.Fatal(err)
	}
	if err := trustedLinkFolder(folder, uid^1); err == nil {
		t.Fatal("trusted a folder owned by another user")
	}
	if err := os.Chmod(folder, 0770); err != nil {
		t.Fatal(err)
	}
	if err := trustedLinkFolder(folder, uid); err == nil {
		t.Fatal("trusted a group-writable shared folder")
	}
	if err := os.Chmod(folder, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	if err := trustedLinkFolder(link, uid); err == nil {
		t.Fatal("trusted a linked folder")
	}
}
