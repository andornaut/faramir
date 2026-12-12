package agentcfg

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/layouttest"
)

func configFileBesideDecoy(t *testing.T) string {
	t.Helper()
	dir := layouttest.ConfigDir(t, `[server]
agent_user = "decoy"
[audit]
log_path = "/var/log/agentcfg-decoy/audit.log"
[[secret.block]]
path = "/srv/agentcfg-decoy"
`)
	file := filepath.Join(dir, "chosen.toml")
	if err := os.WriteFile(file, []byte(`[server]
agent_user = "chosen"
[audit]
log_path = "/var/log/agentcfg-chosen/audit.log"
[[secret.block]]
path = "/srv/agentcfg-chosen"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestRuleReadersUseTheExactConfigFile(t *testing.T) {
	file := configFileBesideDecoy(t)
	layout := RuleLayout(file)
	if layout.ConfigDir != filepath.Dir(file) || layout.AgentUser != "chosen" {
		t.Fatalf("layout = %+v, want the chosen file and its parent directory", layout)
	}
	if len(layout.Blocked) != 1 || layout.Blocked[0].Path != "/srv/agentcfg-chosen" {
		t.Errorf("layout blocked paths = %v, want the chosen file's entry", layout.Blocked)
	}
	blocked := ConfiguredBlocked(file)
	if len(blocked) != 1 || blocked[0].Path != "/srv/agentcfg-chosen" {
		t.Errorf("configured blocked paths = %v, want the chosen file's entry", blocked)
	}
	dirs := InstalledDirs(file)
	if !slices.Contains(dirs, "/var/log/agentcfg-chosen") || slices.Contains(dirs, "/var/log/agentcfg-decoy") {
		t.Errorf("installed directories = %v, want the chosen log directory without the decoy", dirs)
	}
	if dir, found := InstalledDirCovering(file, "/var/log/agentcfg-chosen/audit.log"); !found || dir != "/var/log/agentcfg-chosen" {
		t.Errorf("covering directory = %q, %v, want the chosen log directory", dir, found)
	}
	body, err := AssetFor(Targets["claude"], File{Asset: "agent/claude/settings.local.json.tmpl"}, file)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := RuleEntries(body)
	if err != nil {
		t.Fatal(err)
	}
	if !Named(entries, "/srv/agentcfg-chosen") || Named(entries, "/srv/agentcfg-decoy") {
		t.Errorf("rendered rules = %v, want only the chosen file's blocked path", entries)
	}
}

func TestAMissingConfigFileDoesNotReadItsSibling(t *testing.T) {
	file := filepath.Join(filepath.Dir(configFileBesideDecoy(t)), "missing.toml")
	layout := RuleLayout(file)
	if layout.ConfigDir != filepath.Dir(file) || layout.AgentUser != "" || len(layout.Blocked) != 0 {
		t.Errorf("missing file layout = %+v, want no fields from the sibling config.toml", layout)
	}
	if blocked := ConfiguredBlocked(file); len(blocked) != 0 {
		t.Errorf("missing file blocked paths = %v, want none", blocked)
	}
}

func TestAnEmptyConfigFileUsesTheDefaultLocation(t *testing.T) {
	if dir := RuleLayout("").ConfigDir; dir != filepath.Dir(config.DefaultConfigPath) {
		t.Errorf("default config directory = %q, want %q", dir, filepath.Dir(config.DefaultConfigPath))
	}
}
