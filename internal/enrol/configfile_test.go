package enrol

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostfs"
)

func namedConfig(t *testing.T, body string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "production.toml")
	writeUnenrolFile(t, dir, filepath.Base(file), body)
	writeUnenrolFile(t, dir, config.ConfigFileName, "invalid = [\n")
	return dir, file
}

func TestEnrollmentReadsTheNamedConfigForItsGroupAndAgentRules(t *testing.T) {
	const blocked = "/project/named-config-only"
	dir, file := namedConfig(t, sharedGroupConfig+
		"\n[[secret.block]]\npath = "+strconv.Quote(blocked)+"\n")
	tree := t.TempDir()
	run := &project{
		opts: Options{Dir: tree, ConfigDir: dir, ConfigFile: file},
		uid:  hostfs.Keep, gid: hostfs.Keep,
		targets: []*agentcfg.Target{agentcfg.Targets["claude"]},
	}
	if err := run.resolveGroup(); err != nil {
		t.Fatal(err)
	}
	if run.report.ClientGroup != "faramir-clients" {
		t.Fatalf("group = %q, want named config's group", run.report.ClientGroup)
	}
	if err := run.agentConfig(); err != nil {
		t.Fatal(err)
	}
	body := readUnenrolFile(t, tree, ".claude/settings.local.json")
	if !strings.Contains(string(body), blocked) {
		t.Fatal("agent rules omitted the path declared only in the named config")
	}
}

func TestShareOnlyReadsProtectionFromTheNamedConfig(t *testing.T) {
	tree := t.TempDir()
	dir, file := namedConfig(t, sharedGroupConfig+
		"\n[[secret.block]]\npath = "+strconv.Quote(tree)+"\n")
	_, err := ShareOnly(Options{
		Dir: tree, ConfigDir: dir, ConfigFile: file, ClientGroup: "unused-fixture-group", DryRun: true,
	})
	if err == nil || !strings.Contains(err.Error(), "refusing to share protected path") {
		t.Fatalf("share = %v, want the named config's protection", err)
	}
}

func TestUnenrolUsesTheNamedConfigForLiveAndMissingDirectoryRefusals(t *testing.T) {
	opts := unenrolFixture(t, false)
	dir, file := namedConfig(t, sharedGroupConfig+
		"\n[audit]\nlog_path = "+strconv.Quote(filepath.Join(opts.Dir, "audit.log"))+"\n")
	opts.ConfigDir, opts.ConfigFile = dir, file
	if _, _, _, err := resolveUnenrol(&UnenrolReport{}, opts); err == nil || !strings.Contains(err.Error(), "faramir directory") {
		t.Fatalf("live directory = %v, want named log directory refusal", err)
	}
	if err := refuseMissingScope(opts, filepath.Join(opts.Dir, "gone")); err == nil || !strings.Contains(err.Error(), "faramir directory") {
		t.Fatalf("missing directory = %v, want named log directory refusal", err)
	}
}

func TestUnenrolKeepsRecordsBesideTheNamedConfig(t *testing.T) {
	opts := unenrolFixture(t, true)
	dir := opts.ConfigDir
	opts.ConfigFile = filepath.Join(dir, "production.toml")
	writeUnenrolFile(t, dir, "production.toml", sharedGroupConfig)
	opts.ConfigDir = t.TempDir()
	if _, err := unenrolTree(opts); err != nil {
		t.Fatal(err)
	}
	trees, err := agentcfg.ReadEnrolledWhy(dir)
	if err != nil || len(trees) != 1 || trees[0].Dir == opts.Dir {
		t.Fatalf("records = %+v, %v; want only the other tree", trees, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "production.toml")); err != nil {
		t.Fatal(err)
	}
}
