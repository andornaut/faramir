package hostfs

// Creating directories.

import (
	"os"
	"path/filepath"
	"testing"
)

// Every level created goes to the owner, not just the leaf: an intermediate
// left root-owned is a path its owner cannot traverse.
func TestEnsureDirCreatesEveryLevel(t *testing.T) {
	root := t.TempDir()
	leaf := filepath.Join(root, "config", "sops", "age")
	changed, err := FS{}.EnsureDir(leaf, 0o770|os.ModeSetgid, Keep, Keep, true)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("creating a directory reported no change")
	}
	// Ancestors get traversal, the leaf what was asked for: the secrets directory's
	// 2770 on its parent would let the shared group rename the secrets directory.
	for _, tc := range []struct {
		dir  string
		want os.FileMode
	}{
		{filepath.Join(root, "config"), 0o755},
		{filepath.Join(root, "config", "sops"), 0o755},
		{leaf, 0o770 | os.ModeSetgid},
	} {
		info, err := os.Stat(tc.dir)
		if err != nil {
			t.Fatalf("%s: %v", tc.dir, err)
		}
		if got := chmodBitsOf(info.Mode()); got != tc.want {
			t.Errorf("%s is %v, want %v", tc.dir, got, tc.want)
		}
	}
}

// A second run reports nothing, which is what the changed flag is for.
func TestEnsureDirIsIdempotent(t *testing.T) {
	leaf := filepath.Join(t.TempDir(), "store")
	if _, err := (FS{}).EnsureDir(leaf, 0o2770|os.ModeSetgid, Keep, Keep, true); err != nil {
		t.Fatal(err)
	}
	changed, err := FS{}.EnsureDir(leaf, 0o2770|os.ModeSetgid, Keep, Keep, true)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Error("a second run reported a change it did not make")
	}
}
