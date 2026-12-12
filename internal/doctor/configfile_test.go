package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/layouttest"
)

func TestDiagnoseLoadsTheSelectedConfigFilename(t *testing.T) {
	file := filepath.Join(t.TempDir(), "selected.toml")
	if err := os.WriteFile(file, []byte("[invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := Diagnose(Options{ConfigFile: file})
	for _, finding := range report.Findings {
		if finding.Name == checkConfig && finding.Status == StatusFailed &&
			strings.Contains(finding.Detail, file+" does not load") {
			return
		}
	}
	t.Fatalf("selected file was not loaded: %+v", report.Findings)
}

func TestExpectedDenyPatternsUseTheSelectedConfigFilename(t *testing.T) {
	dir := layouttest.BlockConfigDir(t, "[[secret.block]]\ncommand = \"selected-command\"\n")
	file := filepath.Join(dir, "selected.toml")
	if err := os.Rename(filepath.Join(dir, "config.toml"), file); err != nil {
		t.Fatal(err)
	}
	if patterns := renderedDenyPatterns(file); !strings.Contains(patterns, agentcfg.BlockedCommandRule("selected-command")) {
		t.Fatalf("selected file's command is absent from expected patterns: %s", patterns)
	}
}
