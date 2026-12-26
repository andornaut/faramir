package install

import (
	"fmt"
	"os"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
)

// The machine's agent files go to a directory of this run's own: a test runs
// as an account that cannot write /etc, or as root on a host that has them.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	root, err := os.MkdirTemp("", "faramir-install-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(root) }()
	agentcfg.System.Root, agentcfg.System.UID, agentcfg.System.GID = root, os.Getuid(), os.Getgid()
	return m.Run()
}
