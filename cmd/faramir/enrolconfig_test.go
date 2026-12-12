package main

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/testio"
)

func TestProjectCommandsKeepTheExactConfigFilename(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir, tree := t.TempDir(), t.TempDir()
	file := filepath.Join(dir, "production.toml")
	body := "[command]\ntimeout_sec = 600\n[server]\nagent_user = " + strconv.Quote(account.Username) +
		"\n[audit]\nlog_path = " + strconv.Quote(filepath.Join(tree, "audit.log")) + "\n"
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("invalid = [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FARAMIR_CONFIG", file)
	t.Setenv("FARAMIR_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))
	for _, command := range []string{"enrol", "share", "unenrol"} {
		t.Run(command, func(t *testing.T) {
			args := []string{command, "--dry-run", tree}
			if command == "share" {
				args = append(args, "--group", "unused-fixture-group")
			}
			said, code := testio.CaptureStderr(t, func() int { return run(args) })
			if code != 1 || !strings.Contains(said, "faramir directory") {
				t.Fatalf("exit=%d, stderr=%q; want the named config's audit directory refusal", code, said)
			}
		})
	}
}
