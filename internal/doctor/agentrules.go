package doctor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/hostfs"
)

// diagnoseAgentRules reports every agent and what is configured for it. The
// rules are what refuse the agent's file tools the operator's own key material
// -- ~/.ssh, ~/.config/sops and the like -- which no uid boundary reaches
// because the agent runs as the operator. `faramir init --agent` writes them;
// enrolling a tree does not.
//
// One row each, in use or not: which agents an operator runs cannot be inferred
// from a directory. Only rules missing from an agent in use is a fault.
func diagnoseAgentRules(report *Report, opts Options) {
	if opts.AgentUser == "" {
		report.unaskedf("agent rules", 1, "agent account unknown; not checked\n"+agentUnknown)
		return
	}
	home, err := agentcfg.HomeFor(opts.AgentUser)
	if err != nil || home == "" {
		report.unaskedf("agent rules", 1, "%s's home unreadable; not checked", opts.AgentUser)
		return
	}
	reportEnrolledAgentRules(report, home, opts.configDir())
}

// reportEnrolledAgentRules is diagnoseAgentRules past the account: the rules
// judged against the enrolment record, and the record's stale trees.
func reportEnrolledAgentRules(report *Report, home, configDir string) {
	// A record that cannot be read names no enrolled agent, which would turn an
	// enrolled agent's missing rules into n/a.
	if _, err := agentcfg.ReadEnrolledWhy(configDir); err != nil {
		report.unaskedf("agent rules", 1, "enrolment record not read, so agents are "+
			"judged from %s alone; run doctor as root\n%v", home, err)
	}
	enrolled, stale := agentcfg.EnrolledAgents(configDir)
	reportAgentRules(report, home, enrolled)
	// A tree that has moved or been deleted since it was enrolled. Reported
	// rather than removed: an unmounted tree is not a deleted one.
	for _, tree := range stale {
		report.addf("agent rules", StatusWarn, "enrolled tree %s (%s) no longer "+
			"exists; run `faramir enrol` where it is now", tree.Dir, strings.Join(tree.Agents, ", "))
	}
}

// reportAgentRules is diagnoseAgentRules against a home already resolved, every
// question being about files under a directory rather than about the passwd
// database. enrolled names the agents some tree was enrolled for, which the
// home cannot show: an enrolled agent may leave no trace in this account.
func reportAgentRules(report *Report, home string, enrolled []string) {
	for _, name := range agentcfg.Known() {
		target := agentcfg.Targets[name]
		var missing []string
		for _, file := range target.AccountFiles {
			if !hostfs.Exists(filepath.Join(home, file.Path)) {
				missing = append(missing, "~/"+file.Path)
			}
		}
		switch {
		case len(missing) == 0:
			report.addf("agent rules", StatusOK, "%s: %s", name,
				strings.Join(accountPaths(target), ", "))
		// The rules cover what this install writes and what a [[secret.link]] or
		// [[secret.block]] entry names, which is agentcfg's protected set. Said that
		// way rather than by naming a key elsewhere: a path faramir did not choose
		// is one it does not rule on, and a message that names one makes the
		// default look more protective than it is.
		case slices.Contains(enrolled, name):
			report.addf("agent rules", StatusFailed, "%s: file tools can reach "+
				"protected paths; run `sudo faramir init --agent %s`\nmissing: %s",
				name, name, strings.Join(missing, "\n"))
		case agentInUse(home, target):
			report.addf("agent rules", StatusFailed, "%s: file tools can reach "+
				"protected paths; run `sudo faramir init --agent %s`\nmissing: %s",
				name, name, strings.Join(missing, "\n"))
		default:
			report.addf("agent rules", StatusNA, "%s: not used from this account", name)
		}
	}
}

// hookReachFiles are the settings files whose PreToolUse registration decides
// which tools reach the guard at all: the account-wide one and each enrolled
// tree's. Claude Code only, being the one agent whose registration ever carried
// a matcher narrower than every tool.
func hookReachFiles(home string, dirs []string) []string {
	claude := agentcfg.Targets["claude"]
	paths := make([]string, 0, 1+len(dirs))
	for _, file := range claude.AccountFiles {
		paths = append(paths, filepath.Join(home, file.Path))
	}
	for _, dir := range dirs {
		for _, file := range claude.Files {
			paths = append(paths, filepath.Join(dir, file.Path))
		}
	}
	return paths
}

// hookMatchers is the matcher of every PreToolUse group in one settings file
// that runs faramir's guard, and whether the file could be read at all.
//
// An absent file returns nothing and read=true: what a missing file says is
// diagnoseAgentRules' question, and two checks reporting one missing file is one
// report too many. A file that is there and cannot be opened or parsed returns
// read=false, which is not the same answer and must not be reported as one: a
// run without sudo against another account's home reaches every settings file
// this way, and calling that a pass would pass the very host this check exists
// to catch.
func hookMatchers(path string) (matchers []string, read bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, os.IsNotExist(err)
	}
	var doc struct {
		Hooks struct {
			PreToolUse []struct {
				Matcher *string `json:"matcher"`
				Hooks   []struct {
					Command string `json:"command"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil, false
	}
	var out []string
	for _, group := range doc.Hooks.PreToolUse {
		for _, h := range group.Hooks {
			if !strings.Contains(h.Command, "faramir guard") {
				continue
			}
			matcher := ""
			if group.Matcher != nil {
				matcher = *group.Matcher
			}
			out = append(out, matcher)
			break
		}
	}
	return out, true
}

// diagnoseHookReach asks which tools the registered hook is invoked for.
//
// A registration written before the guard refused paths matches "Bash" alone, so
// the file tools never reach it. That leaves them to the deny rules in the same
// file: one enforcement where there should be two, and the surviving one is a
// list in the operator's own file rather than a program that fails closed.
//
// Reported rather than repaired, an agent's settings being the operator's file:
// re-running the enrolment rewrites the matcher.
func diagnoseHookReach(report *Report, opts Options) {
	if opts.AgentUser == "" {
		return
	}
	home, err := agentcfg.HomeFor(opts.AgentUser)
	if err != nil || home == "" {
		return
	}
	reportHookReach(report, home, opts.configDir())
}

// reportHookReach is diagnoseHookReach past the account.
func reportHookReach(report *Report, home, configDir string) {
	var dirs []string
	var narrow, unread []string
	trees, err := agentcfg.ReadEnrolledWhy(configDir)
	if err != nil {
		// The trees' own files went unexamined, so the home file alone cannot pass.
		unread = append(unread, agentcfg.EnrolledPath(configDir))
	}
	for _, tree := range trees {
		if slices.Contains(tree.Agents, "claude") {
			dirs = append(dirs, tree.Dir)
		}
	}
	for _, path := range hookReachFiles(home, dirs) {
		matchers, read := hookMatchers(path)
		if !read {
			unread = append(unread, path)
			continue
		}
		for _, matcher := range matchers {
			if matcher != "*" {
				narrow = append(narrow, fmt.Sprintf("%s (%q)", path, matcher))
			}
		}
	}
	// Before the pass, and not folded into it. A file that is there and could not
	// be read is the case this check exists for, seen from the outside: a stale
	// registration and an unreadable one look identical from here, and reporting
	// the second as the first is how a host that needs re-enrolling reads as done.
	if len(unread) > 0 && len(narrow) == 0 {
		report.unaskedf("hook reach", len(unread), "not checked; run doctor through "+
			"sudo\nunreadable: %s", strings.Join(unread, ", "))
		return
	}
	if len(narrow) == 0 {
		report.addf("hook reach", StatusOK, "the guard covers every tool")
		return
	}
	report.addf("hook reach", StatusFailed, "the guard covers only some tools; "+
		"run `sudo faramir init` for the account-wide file and `faramir enrol` in "+
		"each tree\n%s", strings.Join(narrow, "\n"))
}

// agentInUse reports whether this agent is present in the home at all: its own
// directory, or any of the rules faramir writes for it. The home markers
// rather than the tree ones, so this agrees with `init --agent auto`.
func agentInUse(home string, target *agentcfg.Target) bool {
	for _, marker := range target.DetectHome {
		if hostfs.Exists(filepath.Join(home, marker)) {
			return true
		}
	}
	for _, file := range target.AccountFiles {
		if hostfs.Exists(filepath.Join(home, file.Path)) {
			return true
		}
	}
	return false
}

// accountPaths is an agent's account-wide files, for a finding that names them.
func accountPaths(target *agentcfg.Target) []string {
	out := make([]string, 0, len(target.AccountFiles))
	for _, file := range target.AccountFiles {
		out = append(out, "~/"+file.Path)
	}
	return out
}
