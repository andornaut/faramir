package enrol

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
)

const (
	homePlugin      = ".config/opencode/plugin/faramir.js"
	homeExtension   = ".pi/agent/extensions/faramir.ts"
	homeKiloRules   = ".kilocode/rules/faramir.md"
	homeAntigravity = ".gemini/config/hooks.json"
)

var kiloSection = agentcfg.SectionBegin + "\nmanaged\n" + agentcfg.SectionEnd + "\n"

func unenrolHomeFixture(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	writeUnenrolFile(t, home, homePlugin, "export const FaramirPlugin = async () => ({})\n")
	// A dotfiles manager's link: the link goes, the file it names stays.
	writeUnenrolFile(t, home, "dotfiles/faramir.ts", "export default () => {}\n")
	if err := os.MkdirAll(filepath.Join(home, filepath.Dir(homeExtension)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "dotfiles/faramir.ts"), filepath.Join(home, homeExtension)); err != nil {
		t.Fatal(err)
	}
	writeUnenrolFile(t, home, ".claude/settings.json",
		`{"permissions":{"deny":["Read(//home/op/.ssh/**)"]},"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"/usr/local/bin/faramir guard --deny-only"},{"command":"/opt/user-hook"}]}]}}`)
	writeUnenrolFile(t, home, ".claude/CLAUDE.md",
		"# Mine\n\nUser prose.\n\n"+agentcfg.SectionBegin+"\nmanaged\n"+agentcfg.SectionEnd+"\n")
	writeUnenrolFile(t, home, agentcfg.CodexHooksFile,
		`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"/usr/local/bin/faramir guard --host codex --deny-only"}]}]}}`)
	writeUnenrolFile(t, home, homeKiloRules, kiloSection)
	writeUnenrolFile(t, home, homeAntigravity,
		`{"faramir":{"enabled":true,"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/faramir guard --host antigravity"}]}]},"mine":{"enabled":true}}`)
	return home
}

// Kilo's rules file is one faramir names: emptied, it goes. Antigravity's hook
// file is the agent's: faramir's entry goes and the rest stays.
func TestUnenrolHomeRemovesKiloRulesAndTheAntigravityHook(t *testing.T) {
	home := unenrolHomeFixture(t)
	if _, err := UnenrolHome(os.Getuid(), home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(home, homeKiloRules)); !os.IsNotExist(err) {
		t.Errorf("an emptied %s survived: %v", homeKiloRules, err)
	}
	body := readUnenrolFile(t, home, homeAntigravity)
	if bytes.Contains(body, []byte("faramir")) || !bytes.Contains(body, []byte(`"mine"`)) {
		t.Errorf("%s = %s, want only the operator's entry", homeAntigravity, body)
	}
}

// Text of the operator's own in Kilo's file keeps it, without the section.
func TestUnenrolHomeKeepsKiloRulesHoldingOtherText(t *testing.T) {
	home := unenrolHomeFixture(t)
	writeUnenrolFile(t, home, homeKiloRules, "Mine.\n\n"+kiloSection)
	if _, err := UnenrolHome(os.Getuid(), home); err != nil {
		t.Fatal(err)
	}
	if body := readUnenrolFile(t, home, homeKiloRules); string(body) != "Mine.\n\n\n" {
		t.Errorf("%s = %q", homeKiloRules, body)
	}
}

func TestUnenrolHomeRemovesHooksPluginsAndSection(t *testing.T) {
	home := unenrolHomeFixture(t)
	report, err := UnenrolHome(os.Getuid(), home)
	if err != nil || !report.Changed {
		t.Fatalf("UnenrolHome = %+v, %v", report, err)
	}
	for _, rel := range []string{homePlugin, homeExtension} {
		if _, err := os.Lstat(filepath.Join(home, rel)); !os.IsNotExist(err) {
			t.Errorf("%s survived: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "dotfiles/faramir.ts")); err != nil {
		t.Errorf("removing the link removed what it named: %v", err)
	}
	for _, rel := range []string{".claude/settings.json", ".claude/CLAUDE.md", agentcfg.CodexHooksFile} {
		if body := readUnenrolFile(t, home, rel); bytes.Contains(body, []byte("faramir")) {
			t.Errorf("faramir's content remains in %s: %s", rel, body)
		}
	}
	settings := readUnenrolFile(t, home, ".claude/settings.json")
	if !bytes.Contains(settings, []byte("Read(//home/op/.ssh/**)")) || !bytes.Contains(settings, []byte("/opt/user-hook")) {
		t.Errorf("lost the operator's configuration: %s", settings)
	}
	if body := readUnenrolFile(t, home, ".claude/CLAUDE.md"); string(body) != "# Mine\n\nUser prose.\n\n\n" {
		t.Errorf("CLAUDE.md = %q", body)
	}
	again, err := UnenrolHome(os.Getuid(), home)
	if err != nil || again.Changed {
		t.Errorf("a second run = %+v, %v; want nothing changed", again, err)
	}
}

// A merged file that cannot be stripped is an error naming it, and does not
// keep the plugins in place: they fail closed once the binary is gone.
func TestUnenrolHomeRemovesPluginsWhenAnEditFails(t *testing.T) {
	home := unenrolHomeFixture(t)
	writeUnenrolFile(t, home, ".config/kilo/kilo.json", "{ not json")
	_, err := UnenrolHome(os.Getuid(), home)
	if err == nil || !strings.Contains(err.Error(), ".config/kilo/kilo.json") {
		t.Fatalf("err = %v, want one naming the unparseable file", err)
	}
	if _, err := os.Lstat(filepath.Join(home, homePlugin)); !os.IsNotExist(err) {
		t.Errorf("the plugin survived a failed edit elsewhere: %v", err)
	}
	if body := readUnenrolFile(t, home, ".claude/settings.json"); !bytes.Contains(body, []byte("faramir guard")) {
		t.Errorf("an edit was written although preparing another failed: %s", body)
	}
}

// Pi Roam's plugin is a folder: emptied, it goes, and one holding a file of the
// operator's stays.
func TestUnenrolHomeRemovesThePiRoamFolder(t *testing.T) {
	const folder = ".config/pi/plugins/faramir"
	for _, kept := range []bool{false, true} {
		home := unenrolHomeFixture(t)
		for _, file := range agentcfg.Targets["pi-roam"].AccountFiles {
			writeUnenrolFile(t, home, file.Path, "x\n")
		}
		if kept {
			writeUnenrolFile(t, home, folder+"/notes.txt", "mine\n")
		}
		if _, err := UnenrolHome(os.Getuid(), home); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(filepath.Join(home, folder))
		if kept && (err != nil || len(entries) != 1) {
			t.Errorf("entries = %v, %v; want only the operator's file", entries, err)
		}
		if !kept && !os.IsNotExist(err) {
			t.Errorf("the emptied folder survived: %v %v", entries, err)
		}
		if _, err := os.Stat(filepath.Join(home, ".config/pi/plugins")); err != nil {
			t.Errorf("the folder Pi Roam reads every plugin from is gone: %v", err)
		}
	}
}

// A file several agents link to loses the section once and stays, with its
// links, even where nothing else is in it and one name is a file faramir owns.
func TestUnenrolHomeStripsASharedInstructionsFileOnce(t *testing.T) {
	const shared = ".agents/AGENTS.md"
	for _, tc := range []struct {
		name, target string
		links        []string
	}{
		{"all are links", shared, []string{".claude/CLAUDE.md", homeKiloRules, ".vibe/AGENTS.md"}},
		{"Kilo's file is the target", homeKiloRules, []string{".claude/CLAUDE.md", ".vibe/AGENTS.md"}},
		{"Kilo's file is the only link", shared, []string{homeKiloRules}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			writeUnenrolFile(t, home, tc.target, kiloSection)
			for _, link := range tc.links {
				linkUnenrolFile(t, home, tc.target, link)
			}
			if _, err := UnenrolHome(os.Getuid(), home); err != nil {
				t.Fatal(err)
			}
			if body := readUnenrolFile(t, home, tc.target); len(bytes.TrimSpace(body)) != 0 {
				t.Errorf("%s = %q, want the section gone", tc.target, body)
			}
			for _, link := range tc.links {
				if _, err := os.Stat(filepath.Join(home, link)); err != nil {
					t.Errorf("%s no longer resolves: %v", link, err)
				}
			}
		})
	}
}

// Two merged files that are one file are still refused.
func TestUnenrolHomeRefusesLinkedHookFiles(t *testing.T) {
	home := t.TempDir()
	writeUnenrolFile(t, home, homeAntigravity, "{}\n")
	linkUnenrolFile(t, home, homeAntigravity, agentcfg.CodexHooksFile)
	if _, err := UnenrolHome(os.Getuid(), home); err == nil || !strings.Contains(err.Error(), "aliases another") {
		t.Errorf("err = %v, want the alias refused", err)
	}
}

func linkUnenrolFile(t *testing.T, home, target, link string) {
	t.Helper()
	path := filepath.Join(home, link)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, target), path); err != nil {
		t.Fatal(err)
	}
}
