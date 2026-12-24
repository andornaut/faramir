package doctor

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/hostfs"
)

// enrolTree writes what `enrol` writes for these agents into a tree, and
// records the enrolment, so the check below is comparing against a tree an
// enrolment actually produced rather than one a test hand-built.
func enrolTree(t *testing.T, configDir string, names ...string) string {
	t.Helper()
	tree := t.TempDir()
	for _, name := range names {
		target := agentcfg.Targets[name]
		render := func(file agentcfg.File) ([]byte, error) {
			return agentcfg.AssetFor(target, file, filepath.Join(configDir, "config.toml"))
		}
		if _, _, err := agentcfg.WriteFiles(
			hostfs.FS{}, nil, tree, "", hostfs.Keep, hostfs.Keep, 0o2770|os.ModeSetgid, true, render, target.Files); err != nil {
			t.Fatal(err)
		}
	}
	// The instruction files every enrolment writes, carrying the credentials
	// section and, for a rules file, the frontmatter that loads it: the tree
	// check compares them now, so a fixture without them reads as drifted.
	section := agentcfg.SectionBegin + "\ntest section\n" + agentcfg.SectionEnd + "\n"
	if err := os.WriteFile(agentcfg.TreeInstructionsFile(tree), []byte(section), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		rules := agentcfg.Targets[name].TreeInstructions
		if rules.Path == "" {
			continue
		}
		path := filepath.Join(tree, rules.Path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(rules.Head+section), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// The account the tree is recorded for is this one: an unresolvable name is
	// its own case, reported as unasked rather than judged as somebody else.
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if err := agentcfg.RecordEnrolment(configDir, agentcfg.EnrolledTree{
		Dir: tree, AgentUser: me.Username, Agents: names,
	}); err != nil {
		t.Fatal(err)
	}
	return tree
}

// findings returns the details of every finding with this name.
func findings(report Report, name string) []Finding {
	var out []Finding
	for _, finding := range report.Findings {
		if finding.Name == name {
			out = append(out, finding)
		}
	}
	return out
}

// A tree still carrying what the enrolment wrote is the ordinary answer.
func TestTreeConfigIsOKWhereTheEnrolmentSurvives(t *testing.T) {
	configDir := t.TempDir()
	enrolTree(t, configDir, "claude")

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Errorf("findings = %+v, want one OK", got)
	}
	if report.Failed {
		t.Error("an intact tree failed the report")
	}
}

// The case this exists for: a tree is shared with the client group and unlink is
// a permission on the directory, so a brokered command can replace the file
// naming the hook. A hand edit reaches the same place. Nothing else would say
// that the project stopped being redacted.
func TestTreeConfigReportsAFileThatNoLongerCarriesTheHook(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	settings := filepath.Join(tree, ".claude", "settings.local.json")
	// What replacing it looks like: valid configuration of somebody's own, with
	// nothing of faramir's in it.
	if err := os.WriteFile(settings, []byte(`{"model":"whatever"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("findings = %+v, want one warning", got)
	}
	if !strings.Contains(got[0].Detail, settings) {
		t.Errorf("the finding does not name the file: %s", got[0].Detail)
	}
	// Warned, not failed: the record says what was enrolled, not what the tree
	// is now, and a checkout that moved or a branch without these files reads
	// the same way from here.
	if report.Failed {
		t.Error("tree config drift failed the report rather than warning")
	}
}

// The file is the project's to edit, and only faramir's keys are its own. A
// project that added keys beside them still carries what the enrolment wrote.
func TestTreeConfigAcceptsTheProjectsOwnKeysBesideOurs(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	settings := filepath.Join(tree, ".claude", "settings.local.json")

	current, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := agentcfg.MergeJSON(current, []byte(`{"model":"opus","env":{"X":"1"}}`+"\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, theirs, 0o640); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Errorf("findings = %+v, want one OK: a project's own keys are not drift", got)
	}
}

// A tree that has gone is diagnoseAgentRules' finding, and reporting it twice
// would have an operator chasing a file on a path that is not there.
func TestTreeConfigPassesOverATreeThatIsGone(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	if err := os.RemoveAll(tree); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "tree config")
	// Fatal, since the assertion below indexes it: a check that produced no
	// finding would otherwise panic here rather than report.
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Fatalf("findings = %+v, want one OK", got)
	}
	if strings.Contains(got[0].Detail, tree) {
		t.Errorf("a tree that is gone was named here as well: %s", got[0].Detail)
	}
}

// A file an install would refuse to write is named before a run stops on it.
func TestEditableFilesReportsWhatAnInstallWouldRefuse(t *testing.T) {
	home := t.TempDir()
	// A dangling link at a path init edits, which EditedFile refuses.
	path := filepath.Join(home, agentcfg.Targets["claude"].HomeInstructions)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "nothing-here.md"), path); err != nil {
		t.Fatal(err)
	}

	var report Report
	reportEditableFiles(&report, home, os.Getuid(), Options{ConfigFile: filepath.Join(t.TempDir(), "config.toml")})

	got := findings(report, "agent file ownership")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("findings = %+v, want one warning", got)
	}
	if !strings.Contains(got[0].Detail, path) {
		t.Errorf("the finding does not name the file: %s", got[0].Detail)
	}
	// Warned, not failed: nothing is unguarded, and what is named is a file the
	// next run cannot update.
	if report.Failed {
		t.Error("a file an install would refuse failed the report")
	}
}

// The tree's own instructions file is asked about too. Every enrolment writes
// it whatever the tree was enrolled for, and no target names it, so a tree
// whose AGENTS.md is a link out of it would pass this check clean and then stop
// the next `enrol`.
func TestEditableFilesReportsATreesOwnInstructionsFile(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	path := filepath.Join(tree, "AGENTS.md")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tree, "nothing-here.md"), path); err != nil {
		t.Fatal(err)
	}

	var report Report
	reportEditableFiles(&report, t.TempDir(), os.Getuid(), Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "agent file ownership")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("findings = %+v, want one warning", got)
	}
	if !strings.Contains(got[0].Detail, path) {
		t.Errorf("the finding does not name the tree's instructions file: %s", got[0].Detail)
	}
}

// A home whose files are all the operator's, or not there yet, is the ordinary
// answer and must not read as a warning.
func TestEditableFilesIsOKWhereEveryFileIsTheOperatorsOwn(t *testing.T) {
	var report Report
	reportEditableFiles(&report, t.TempDir(), os.Getuid(), Options{ConfigFile: filepath.Join(t.TempDir(), "config.toml")})

	got := findings(report, "agent file ownership")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Errorf("findings = %+v, want one OK", got)
	}
}

// An account with nothing of faramir's in its home has nothing to report.
func TestEditableFilesIsOKWhereThereIsNothingToRefuse(t *testing.T) {
	var report Report
	diagnoseEditableFiles(&report, Options{ConfigFile: filepath.Join(t.TempDir(), "config.toml")})

	got := findings(report, "agent file ownership")
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want one", got)
	}
	// With no operator named it cannot be asked at all, which is counted as
	// unasked rather than passed: a check that could not run is not a check
	// that found nothing.
	if report.NotAsked != 1 {
		t.Errorf("NotAsked = %d, want 1: a check that could not run must not read "+
			"as one that passed", report.NotAsked)
	}
	if !strings.Contains(got[0].Detail, "--agent-user") {
		t.Errorf("the finding does not say how to ask it: %s", got[0].Detail)
	}
}

// A tree whose CLAUDE.md is a link to its AGENTS.md is what an operator keeping
// one file for every agent has, and the enrolment writes it once. Reported as a
// pair of writes with one survivor, doctor would name a file the next
// `enrol` writes without complaint.
func TestEditableFilesAcceptsATreesLinkedClaudeFile(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	agents := filepath.Join(tree, "AGENTS.md")
	if err := os.WriteFile(agents, []byte("# Project\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(agents, filepath.Join(tree, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}

	var report Report
	reportEditableFiles(&report, t.TempDir(), os.Getuid(), Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "agent file ownership")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Errorf("findings = %+v, want one OK", got)
	}
}

// A home whose agents' instructions files are links to one is what `init` writes
// once, so doctor has nothing to report.
func TestEditableFilesAcceptsAHomesSharedInstructionsFile(t *testing.T) {
	home := t.TempDir()
	shared := filepath.Join(home, "AGENTS.md")
	if err := os.WriteFile(shared, []byte("# Mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"claude", "codex"} {
		path := filepath.Join(home, agentcfg.Targets[name].HomeInstructions)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(shared, path); err != nil {
			t.Fatal(err)
		}
	}
	targets, err := agentcfg.Resolve(nil, agentcfg.ScopeHome, home, home)
	if err != nil || len(targets) < 2 {
		t.Fatalf("Resolve = %d targets, %v; want both agents found", len(targets), err)
	}

	var report Report
	reportEditableFiles(&report, home, os.Getuid(), Options{ConfigFile: filepath.Join(t.TempDir(), "config.toml")})

	got := findings(report, "agent file ownership")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Errorf("findings = %+v, want one OK", got)
	}
}

// A record that cannot be read is not one naming nothing: reporting it as an
// empty enrolment tells an operator with a host of enrolled trees they have
// none, and drops every enrolled agent to n/a beside it.
func TestTreeConfigFailsOnARecordItCannotRead(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "enrolled.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})
	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusFailed {
		t.Fatalf("findings = %+v, want one failure", got)
	}
	if !strings.Contains(got[0].Detail, "unreadable") {
		t.Errorf("the failure does not say the enrolments are unknown: %s", got[0].Detail)
	}
}

// Every harness requires the shared managed credentials section.
func TestTreeConfigReportsAStrippedInstructionsFile(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "antigravity")
	rules := agentcfg.TreeInstructionsFile(tree)
	if err := os.WriteFile(rules, []byte("tidied\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})
	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("findings = %+v, want one warning", got)
	}
	if !strings.Contains(got[0].Detail, rules) {
		t.Errorf("the warning does not name the stripped file: %s", got[0].Detail)
	}
}

// A hand edit that appends a key leaves the file semantically identical and
// not in the merge's normal form; warning that the hook or the rules are
// missing over key order sends an operator hunting for a loss that did not
// happen.
func TestTreeConfigAcceptsAnUnsortedButIntactFile(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	settings := filepath.Join(tree, ".claude", "settings.local.json")
	body, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	doc["zz-model"] = "opus"
	// Marshalled by hand into a non-normal form: unindented, which no merge
	// output is.
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, edited, 0o640); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})
	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Errorf("findings = %+v, want one OK: form is not drift", got)
	}
}

// The mode and the sticky bit are the precondition for the substitution the
// tree check catches only after the fact: group write on an enforcing file is
// the client group rewriting what refuses it, and a directory without sticky
// lets a brokered command rename the file aside whatever its mode.
func TestTreeModesReportsWritableFilesAndUnstickyDirectories(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	settings := filepath.Join(tree, ".claude", "settings.local.json")
	if err := os.Chmod(filepath.Join(tree, ".claude"), 0o770|os.ModeSetgid|os.ModeSticky); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeModes(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})
	got := findings(report, "tree modes")
	if len(got) != 1 || got[0].Status != StatusOK {
		t.Fatalf("findings = %+v, want one OK on an intact tree", got)
	}

	if err := os.Chmod(settings, 0o660); err != nil {
		t.Fatal(err)
	}
	report = Report{}
	diagnoseTreeModes(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})
	got = findings(report, "tree modes")
	if len(got) != 1 || got[0].Status != StatusFailed {
		t.Fatalf("findings = %+v, want a failure on a group-writable hook file", got)
	}
	if !strings.Contains(got[0].Detail, settings) {
		t.Errorf("the failure does not name the file: %s", got[0].Detail)
	}

	if err := os.Chmod(settings, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(tree, ".claude"), 0o770|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	report = Report{}
	diagnoseTreeModes(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})
	got = findings(report, "tree modes")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("findings = %+v, want a warning on a directory without sticky", got)
	}
}

// The rules an enrolment writes are the rules doctor re-renders to compare
// against. Both go through RuleLayout, so a tree that was just enrolled is not
// reported as drifted.
func TestWhatAnEnrolmentWritesIsWhatDoctorCompares(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "project")
	if err := os.MkdirAll(filepath.Join(tree, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := agentcfg.Targets["claude"]
	file := target.Files[0]
	body, err := agentcfg.AssetFor(target, file, "/etc/faramir/config.toml")
	if err != nil {
		t.Fatal(err)
	}
	// Through the merge, as WriteFiles writes it: the first write is
	// byte-for-byte what a second would produce, and the asset as authored is
	// not.
	merged, err := agentcfg.MergeJSON(nil, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tree, file.Path)
	if err := os.WriteFile(path, merged, 0o640); err != nil {
		t.Fatal(err)
	}
	carries, err := carriesWhatWeWrite(target, file, path, "/etc/faramir/config.toml")
	if err != nil {
		t.Fatal(err)
	}
	if !carries {
		t.Error("a file written by an enrolment reads as drifted to the check that " +
			"compares it, so doctor would report every enrolled tree")
	}
}

// A rule faramir has stopped writing, left in an enrolled tree's file and
// settled there by a re-enrolment.
//
// The merge keeps a string its record does not name, so `enrol` does not remove
// the rule: it rewrites the file in the merge's own order with the rule still
// in it. Until that run the order differs and carriesWhatWeWrite calls the file
// drifted, which reads as one missing what faramir writes; afterwards the file
// is what a merge produces, that check passes, and nothing reports the rule at
// all. `agent rule drift` asks this question of the account-wide files and
// reaches no tree. For the wrapper's directory the rule is Claude Code refusing
// every command the tree runs, so the state nothing reported is the state that
// lasts.
func TestTreeConfigReportsARuleFaramirNoLongerWrites(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "claude")
	settings := filepath.Join(tree, ".claude", "settings.local.json")

	// A path an older layout used, which is how looksManaged recognises one:
	// the name is what says whose it was.
	const stale = "Read(//srv/faramir-old/age.key)"
	body, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	// Appended to the rules the enrolment wrote, which is what a leftover is.
	// Replacing them would be a file short of what faramir writes, which the
	// check beside this one already reports.
	perms, ok := doc["permissions"].(map[string]any)
	if !ok {
		t.Fatalf("the enrolled file carries no permissions object: %s", body)
	}
	deny, ok := perms["deny"].([]any)
	if !ok {
		t.Fatalf("the enrolled file carries no deny list: %s", body)
	}
	perms["deny"] = append(deny, stale)
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	// Through the merge, which is what the next `enrol` writes: the file is then
	// in the form that check compares against, so this is the tree an operator
	// is left with rather than the moment before they were told to re-run.
	settled, err := agentcfg.MergeJSON(edited, treeAsset(t, "claude", settings, configDir), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, settled, 0o640); err != nil {
		t.Fatal(err)
	}

	var report Report
	diagnoseTreeConfig(&report, Options{ConfigFile: filepath.Join(configDir, "config.toml")})

	got := findings(report, "tree config")
	if len(got) != 1 || got[0].Status != StatusWarn {
		t.Fatalf("findings = %+v, want one warning", got)
	}
	for _, want := range []string{settings, stale} {
		if !strings.Contains(got[0].Detail, want) {
			t.Errorf("the finding does not say %q: %s", want, got[0].Detail)
		}
	}
}

// treeAsset is what an enrolment writes into a tree for the file at path.
func treeAsset(t *testing.T, agent, path, configDir string) []byte {
	t.Helper()
	target := agentcfg.Targets[agent]
	for _, file := range target.Files {
		if !strings.HasSuffix(path, file.Path) {
			continue
		}
		body, err := agentcfg.AssetFor(target, file, filepath.Join(configDir, "config.toml"))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	t.Fatalf("%s writes no file at %s", agent, path)
	return nil
}

func TestVibeTreeConfigPreservesOtherHooksAndReportsGuardDrift(t *testing.T) {
	configDir := t.TempDir()
	tree := enrolTree(t, configDir, "mistral")
	target := agentcfg.Targets["mistral"]
	file := target.Files[0]
	path := filepath.Join(tree, file.Path)
	ours, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	combined := slices.Concat(ours, []byte("\n[[hooks]]\nname = \"coordination\"\ntype = \"session_start\"\ncommand = \"ck session\"\n"))
	if err := os.WriteFile(path, combined, 0o640); err != nil {
		t.Fatal(err)
	}
	if good, err := carriesWhatWeWrite(target, file, path, filepath.Join(configDir, "config.toml")); err != nil || !good {
		t.Fatalf("doctor rejected healthy hooks beside another hook: %v", err)
	}
	drifted := strings.Replace(string(combined), "strict = true", "strict = false", 1)
	if err := os.WriteFile(path, []byte(drifted), 0o640); err != nil {
		t.Fatal(err)
	}
	if good, err := carriesWhatWeWrite(target, file, path, filepath.Join(configDir, "config.toml")); err != nil || good {
		t.Fatalf("doctor accepted a non-strict guard: %v", err)
	}
}
