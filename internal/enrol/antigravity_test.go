package enrol

import (
	"slices"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/hostfs"
)

// Both halves work from the same tree files, so detecting the sibling in a tree
// an enrolment covers is not finding an agent nothing redacts.
// Warning there would send an operator to enrol a second agent over the same
// bytes.
func TestEnrollingOneHalfDoesNotReportTheOtherAsUncovered(t *testing.T) {
	tree := t.TempDir()
	writeUnenrolFile(t, tree, ".agents/mcp_config.json", "{}\n")
	if found := agentcfg.Detected(tree, ""); !slices.Contains(found, "antigravity") {
		t.Fatalf("detected %v, want the sibling among them", found)
	}
	run := &project{opts: Options{Dir: tree, ConfigDir: t.TempDir()},
		uid: hostfs.Keep, gid: hostfs.Keep,
		targets: []*agentcfg.Target{agentcfg.Targets["agy"]}}
	if err := run.agentConfig(); err != nil {
		t.Fatal(err)
	}
	for _, warning := range run.report.Warnings {
		if strings.Contains(warning, "not enrolled") {
			t.Errorf("the sibling was reported as an agent nothing covers: %s", warning)
		}
	}
	// The hook is account-wide now, so an enrolment writes the tree no files at
	// all: what it leaves is the prose. Asserted so that a tree file reappearing
	// is noticed rather than assumed.
	if len(agentcfg.Targets["agy"].Files) != 0 {
		t.Errorf("the enrolment writes %d file(s) into a tree, where the guard is "+
			"installed for the account", len(agentcfg.Targets["agy"].Files))
	}
}
