package enrol

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/hostfs"
)

func TestReenrolmentCombinesPreviouslyEnabledHarnesses(t *testing.T) {
	tree, configDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, ".codex"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, agentcfg.CodexHooksFile), []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := agentcfg.RecordEnrolment(configDir, agentcfg.EnrolledTree{
		Dir: tree, Agents: []string{"codex", "pi"},
	}); err != nil {
		t.Fatal(err)
	}
	run := &project{
		opts: Options{Dir: tree, ConfigDir: configDir}, uid: hostfs.Keep, gid: hostfs.Keep,
		targets: []*agentcfg.Target{agentcfg.Targets["claude"]},
	}
	for range 2 {
		if err := run.instructions(); err != nil {
			t.Fatal(err)
		}
	}
	body, err := os.ReadFile(filepath.Join(tree, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"- claude", "- codex", "- pi", "Never route around a refusal"} {
		if strings.Count(string(body), want) != 1 {
			t.Errorf("shared instructions must contain %q once", want)
		}
	}
	if strings.Count(string(body), agentcfg.SectionBegin) != 1 || len(run.instructionsFiles()) != 1 {
		t.Fatal("one project file must receive one managed section")
	}
	if got := run.enabledTargets(); len(got) != 3 {
		t.Fatalf("enabled harnesses = %d, want 3", len(got))
	}
	// Preflight uses the same union when configuring hooks and recording agents.
	targets := run.enabledTargets()
	names := make([]string, 0, len(targets))
	for _, target := range targets {
		names = append(names, target.Name)
	}
	if err := agentcfg.RecordEnrolment(configDir, agentcfg.EnrolledTree{Dir: tree, Agents: names}); err != nil {
		t.Fatal(err)
	}
	records := agentcfg.ReadEnrolled(configDir)
	if len(records) != 1 || len(records[0].Agents) != 3 {
		t.Fatalf("project enrolment was split or lost a harness: %+v", records)
	}
}

func TestReenrolmentDoesNotRestoreRemovedProjectRouting(t *testing.T) {
	tree, configDir := t.TempDir(), t.TempDir()
	// Other harness customizations can remain after its routing hook is removed.
	if err := os.MkdirAll(filepath.Join(tree, ".claude", "skills"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := agentcfg.RecordEnrolment(configDir, agentcfg.EnrolledTree{
		Dir: tree, Agents: []string{"claude", "pi"},
	}); err != nil {
		t.Fatal(err)
	}
	run := &project{
		opts: Options{Dir: tree, ConfigDir: configDir}, uid: hostfs.Keep, gid: hostfs.Keep,
		targets: []*agentcfg.Target{agentcfg.Targets["opencode"]},
	}
	for _, target := range run.enabledTargets() {
		if target.Name == "claude" {
			t.Fatal("re-enrolment would restore removed Claude routing")
		}
	}
	if err := run.instructions(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(tree, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "- claude") || !strings.Contains(string(body), "- pi") || !strings.Contains(string(body), "- opencode") {
		t.Fatal("shared instructions do not match enabled harnesses")
	}
	if err := agentcfg.RecordEnrolment(configDir, agentcfg.EnrolledTree{Dir: tree, Agents: []string{"opencode"}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range agentcfg.ReadEnrolled(configDir)[0].Agents {
		if name == "claude" {
			t.Fatal("the registry retained removed routing after the shared section excluded it")
		}
	}
}

func TestUnreadableEnrolmentRecordDoesNotReplaceSharedInstructions(t *testing.T) {
	tree, configDir := t.TempDir(), t.TempDir()
	path := filepath.Join(tree, "AGENTS.md")
	const before = "User text and existing managed instructions\n"
	if err := os.WriteFile(path, []byte(before), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentcfg.EnrolledPath(configDir), []byte("invalid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := &project{opts: Options{Dir: tree, ConfigDir: configDir}, uid: hostfs.Keep, gid: hostfs.Keep}
	if err := run.instructions(); err == nil {
		t.Fatal("unknown enrolled harnesses must stop the write")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != before {
		t.Fatal("existing instructions changed with an unreadable enrolment record")
	}
}

func TestEnrolmentLeavesOtherInstructionFilesUnchanged(t *testing.T) {
	for _, other := range []string{"CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", ".claude/CLAUDE.md", ".agents/rules/faramir.md"} {
		t.Run(other, func(t *testing.T) {
			tree := t.TempDir()
			path := filepath.Join(tree, other)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			before := "@AGENTS.md\n\nUser instructions\n" + agentcfg.SectionBegin + "\nEarlier credentials\n" + agentcfg.SectionEnd + "\n"
			if err := os.WriteFile(path, []byte(before), 0o640); err != nil {
				t.Fatal(err)
			}
			run := &project{
				opts: Options{Dir: tree}, uid: hostfs.Keep, gid: hostfs.Keep,
				targets: []*agentcfg.Target{agentcfg.Targets["claude"], agentcfg.Targets["codex"]},
			}
			if err := run.instructions(); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || string(after) != before {
				t.Fatal("user text or an earlier managed section was changed")
			}
			canonical, err := os.ReadFile(filepath.Join(tree, "AGENTS.md"))
			if err != nil || !strings.Contains(string(canonical), "Never route around a refusal") {
				t.Fatal("canonical managed protections were not written")
			}
			if warnings := strings.Join(run.report.Warnings, "\n"); strings.Contains(warnings, path) {
				t.Fatalf("a file this command does not manage was reported: %s", warnings)
			}
		})
	}
}

func TestBuiltInHarnessesUseOnlyCanonicalProjectInstructions(t *testing.T) {
	for _, name := range agentcfg.Known() {
		target := agentcfg.Targets[name]
		if path := target.TreeInstructions.Path; path != "" && path != "AGENTS.md" {
			t.Errorf("%s has alternate project target %s", name, path)
		}
	}
	for name, want := range map[string]string{
		"claude": ".claude/CLAUDE.md", "codex": ".codex/AGENTS.md", "agy": ".gemini/GEMINI.md",
	} {
		if got := agentcfg.Targets[name].HomeInstructions; got != want {
			t.Errorf("%s global target = %s, want %s", name, got, want)
		}
	}
}

func TestAnAliasedCanonicalFileGetsOneSectionAndGlobalInstructionsAreKept(t *testing.T) {
	home := t.TempDir()
	homeAlias := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(home, homeAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o750); err != nil {
		t.Fatal(err)
	}
	global := filepath.Join(home, ".claude", "CLAUDE.md")
	if err := os.WriteFile(global, []byte("User policy\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(home, "project")
	if err := os.Mkdir(tree, 0o750); err != nil {
		t.Fatal(err)
	}
	// The canonical name may be an existing alias of another instruction file.
	aliased := filepath.Join(tree, "CLAUDE.md")
	if err := os.WriteFile(aliased, []byte("Project text\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(aliased, filepath.Join(tree, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	run := &project{
		opts: Options{Dir: tree}, uid: hostfs.Keep, gid: hostfs.Keep, agentHome: homeAlias,
		targets: []*agentcfg.Target{agentcfg.Targets["claude"]},
	}
	if err := run.instructions(); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(global); err != nil || string(body) != "User policy\n" {
		t.Fatal("global instructions were changed")
	}
	if body, err := os.ReadFile(aliased); err != nil || !strings.Contains(string(body), "Project text") || strings.Count(string(body), agentcfg.SectionBegin) != 1 {
		t.Fatal("aliased project content was lost or received competing sections")
	}
}
