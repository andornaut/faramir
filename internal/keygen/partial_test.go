package keygen

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errDiskFull = errors.New("synthetic write failure")

func failWrites(t *testing.T, before func()) {
	t.Helper()
	original := write
	t.Cleanup(func() { write = original })
	write = func(*os.File, []byte) (int, error) {
		if before != nil {
			before()
		}
		return 0, errDiskFull
	}
}

// O_EXCL refuses to replace a key file, so a short one left by a failed write
// would fail every later call.
func TestAFailedWriteLeavesNoKeyFile(t *testing.T) {
	makers := map[string]func(string) error{
		"age": func(path string) error { _, _, err := Age(path); return err },
		"ssh": func(path string) error { _, _, err := SSH(path, "comment"); return err },
	}
	for name, mint := range makers {
		t.Run(name, func(t *testing.T) {
			failWrites(t, nil)
			path := filepath.Join(t.TempDir(), "key")
			if err := mint(path); !errors.Is(err, errDiskFull) {
				t.Fatalf("err = %v", err)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("the partial key remains: %v", err)
			}
		})
	}
}

func TestAPartialKeyThatCannotBeRemovedIsNamed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	// A non-empty directory in the key's place is what os.Remove refuses as any user.
	failWrites(t, func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(path, "kept"), 0o700); err != nil {
			t.Fatal(err)
		}
	})
	_, _, err := Age(path)
	if !errors.Is(err, errDiskFull) || !strings.Contains(err.Error(), path+" was not removed") {
		t.Fatalf("err = %v", err)
	}
}

func TestAFailedPublicHalfRemovesOnlyThePrivateKeyItMade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.Mkdir(path+".pub", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SSH(path, "comment"); err == nil {
		t.Fatal("no error with a directory where the public half goes")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the private key remains without its public half: %v", err)
	}
	if info, err := os.Lstat(path + ".pub"); err != nil || !info.IsDir() {
		t.Fatalf("something this call did not create was removed: %v", err)
	}
}
