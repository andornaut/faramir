package agentcfg

// The Antigravity family: one tree, two names, one hook.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/config"
)

// Enrolling either half writes the same bytes. They are told apart by what they
// keep in a home, not by anything in a tree, so a second enrolment naming the
// other must be a no-op rather than a rewrite, and an operator running both
// must not watch the file change back and forth.
func TestEitherHalfOfTheFamilyWritesTheSameTree(t *testing.T) {
	filePath := config.FileIn(t.TempDir())
	for _, file := range Targets["agy"].Files {
		fromCLI, err := AssetFor(Targets["agy"], file, filePath)
		if err != nil {
			t.Fatal(err)
		}
		fromIDE, err := AssetFor(Targets["antigravity"], file, filePath)
		if err != nil {
			t.Fatal(err)
		}
		if string(fromCLI) != string(fromIDE) {
			t.Errorf("%s differs between the two halves, so enrolling one rewrites "+
				"what the other wrote:\n%s\n---\n%s", file.Path, fromCLI, fromIDE)
		}
	}
}

// The hook registration names the guard, the dialect and a tool matcher that
// takes everything. Each of those fails silently on its own: no guard and the
// command runs unwrapped, no dialect and the reply is in a shape the agent
// ignores, and a matcher naming one tool leaves a payload the guard cannot read
// arriving on a tool nothing answers for.
func TestTheHookRegistrationNamesTheGuardAndTheDialect(t *testing.T) {
	target := Targets["agy"]
	var hook File
	// In a home: the hook is installed for the account, so it routes what the
	// agent runs in every workspace rather than in an enrolled one.
	for _, file := range target.AccountFiles {
		if strings.HasSuffix(file.Path, "hooks.json") {
			hook = file
		}
	}
	if hook.Path == "" {
		t.Fatal("nothing registers the hook, so nothing routes what the agent runs")
	}
	body, err := AssetFor(target, hook, config.FileIn(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}

	var doc map[string]struct {
		Enabled    bool `json:"enabled"`
		PreToolUse []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				Timeout int    `json:"timeout"`
			} `json:"hooks"`
		} `json:"PreToolUse"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("the registration is not JSON the agent can read: %v\n%s", err, body)
	}
	entry, ok := doc["faramir"]
	if !ok {
		t.Fatalf("the registration is not under a name of faramir's own:\n%s", body)
	}
	if !entry.Enabled {
		t.Error("the hook is registered disabled, so nothing it would refuse is refused")
	}
	if len(entry.PreToolUse) != 1 || len(entry.PreToolUse[0].Hooks) != 1 {
		t.Fatalf("want one PreToolUse hook:\n%s", body)
	}
	if got := entry.PreToolUse[0].Matcher; got != "*" {
		t.Errorf("matcher = %q, want every tool: a payload the guard cannot read "+
			"has to refuse whatever tool it arrived on", got)
	}
	command := entry.PreToolUse[0].Hooks[0].Command
	if !strings.Contains(command, "faramir guard") {
		t.Errorf("the hook does not run the guard: %q", command)
	}
	// The family's name, not the target's: the same file is written by both.
	if !strings.Contains(command, "--host "+antigravityFamily) {
		t.Errorf("the hook names no dialect the guard answers in: %q", command)
	}
	if entry.PreToolUse[0].Hooks[0].Timeout == 0 {
		t.Error("the hook has no timeout, so a guard that stops answering hangs the agent")
	}
}

// sharedHook renders the account-wide hook file against a binary in binDir, and
// returns the file's bytes with its one handler.
func sharedHook(t *testing.T, binDir string) (body []byte, command string, timeout int) {
	t.Helper()
	target := Targets[antigravityFamily]
	for _, file := range target.AccountFiles {
		if file.Path != antigravityAccountHooks {
			continue
		}
		body, err := RenderData(file.Asset, PluginData{BinDir: binDir, Family: target.FamilyName()})
		if err != nil {
			t.Fatal(err)
		}
		handlers := sharedHookHandlers(t, body)
		if len(handlers) != 1 {
			t.Fatalf("want one handler:\n%s", body)
		}
		return body, handlers[0].Command, handlers[0].Timeout
	}
	t.Fatalf("nothing writes %s", antigravityAccountHooks)
	return nil, "", 0
}

type hookHandler struct {
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

// sharedHookHandlers is every handler under faramir's own key.
func sharedHookHandlers(t *testing.T, body []byte) []hookHandler {
	t.Helper()
	var doc map[string]struct {
		PreToolUse []struct {
			Hooks []hookHandler `json:"hooks"`
		} `json:"PreToolUse"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
	var out []hookHandler
	for _, group := range doc[antigravityHookKey].PreToolUse {
		out = append(out, group.Hooks...)
	}
	return out
}

// guardLimit is the time the hook gives the guard, in seconds.
var guardLimit = regexp.MustCompile(`timeout -s KILL (\d+) `)

// Antigravity runs the call when a hook fails, so the command has to answer with
// a deny and exit 0 whatever the guard does, and before the host's own timeout.
func TestTheHookDeniesWhenTheGuardFails(t *testing.T) {
	const payload = `{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}`
	// Backslashes, quotes, a percent sign and multibyte text reach the host as
	// the guard wrote them.
	const answer = `{"decision":"allow","overwrite":{"CommandLine":"printf '%s\\n' \"$HOME\" \u0001 Ёé"}}`
	for _, tc := range []struct {
		name, guard string
		want        string // empty for a deny
		silent      bool
	}{
		{name: "missing"},
		{name: "exits nonzero", guard: "exit 2"},
		{name: "partial answer then failure", guard: `printf '{"decision":"al'; exit 1`},
		{name: "whole answer then failure", guard: `printf '{"decision":"allow"}'; exit 1`},
		{name: "killed", guard: `kill -KILL $$`},
		{name: "hangs", guard: `trap '' TERM; printf '{"decision":"al'; sleep 20`},
		{name: "succeeds", guard: "cat <<'EOF'\n" + answer + "\nEOF", want: answer},
		{name: "reads the payload", guard: "cat", want: payload},
		{name: "succeeds with no answer", guard: "exit 0", silent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			if tc.guard != "" {
				stub := "#!/bin/sh\n[ \"$*\" = 'guard --host antigravity' ] || exit 64\n" + tc.guard + "\n"
				if err := os.WriteFile(filepath.Join(binDir, BinaryName), []byte(stub), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			_, command, _ := sharedHook(t, binDir)
			cmd := exec.Command("sh", "-c", guardLimit.ReplaceAllString(command, "timeout -s KILL 1 "))
			cmd.Stdin = strings.NewReader(payload)
			out, err := cmd.Output()
			if err != nil {
				t.Errorf("the hook failed, so the call runs: %v", err)
			}
			if tc.want != "" || tc.silent {
				if string(out) != tc.want {
					t.Errorf("answer = %q, want the guard's own %q", out, tc.want)
				}
				return
			}
			var got struct {
				Decision string `json:"decision"`
				Reason   string `json:"reason"`
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("answer = %q, want one JSON document: %v", out, err)
			}
			if got.Decision != "deny" || got.Reason == "" {
				t.Errorf("answer = %s, want a deny with a reason", out)
			}
		})
	}
}

func TestTheHookAnswersBeforeTheHostsTimeout(t *testing.T) {
	_, command, timeout := sharedHook(t, "/usr/local/bin")
	match := guardLimit.FindStringSubmatch(command)
	if match == nil {
		t.Fatalf("nothing limits the guard: %s", command)
	}
	if limit, err := strconv.Atoi(match[1]); err != nil || limit >= timeout {
		t.Errorf("the guard may take %ss of the host's %ds, so a hang runs the call", match[1], timeout)
	}
}

// A second init replaces the hook, whichever command the file carries, and
// keeps a handler the operator added beside it.
func TestInitReplacesTheSharedHook(t *testing.T) {
	ours, command, _ := sharedHook(t, "/usr/local/bin")
	for name, existing := range map[string]string{
		"the guard run directly": "/usr/local/bin/faramir guard --host antigravity",
		"the same command":       command,
		"another limit and path": strings.Replace(guardLimit.ReplaceAllString(command,
			"timeout -s KILL 3 "), "/usr/local/bin/", "/opt/bin/", 1),
	} {
		t.Run(name, func(t *testing.T) {
			merged, err := MergeJSON([]byte(`{"faramir":{"PreToolUse":[{"matcher":"*","hooks":[`+
				`{"command":`+jsonString(existing)+`},{"command":"/opt/mine"}]}]}}`), ours, nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, handler := range sharedHookHandlers(t, merged) {
				got = append(got, handler.Command)
			}
			if len(got) != 2 || got[0] != "/opt/mine" || got[1] != command {
				t.Errorf("handlers = %q, want the operator's and one of faramir's", got)
			}
		})
	}
}

// faramir writes ~/.gemini/config/hooks.json for either half of the family, so
// that directory is evidence of faramir rather than of an agent. Detecting on it
// made installing for one half report the other as present and its own file as
// missing, for an agent nobody installed.
//
// An agent's own file marking itself is deliberate: it is what makes a second
// `init` refresh what the first wrote rather than decide the agent is gone. One
// agent's file marking another is not.
func TestNoAgentIsDetectedByAFileWrittenForAnother(t *testing.T) {
	written := map[string][]string{}
	for _, name := range Known() {
		for _, file := range Targets[name].AccountFiles {
			written[file.Path] = append(written[file.Path], name)
		}
	}
	for path, writers := range written {
		if len(writers) < 2 {
			continue
		}
		// A file two agents share cannot say which of them is here.
		for _, name := range Known() {
			for _, marker := range Targets[name].DetectHome {
				if strings.HasPrefix(path, strings.TrimSuffix(marker, "/")+"/") || path == marker {
					t.Errorf("%s is detected by %q, which faramir writes for %v: "+
						"installing for one reports the others as present",
						name, marker, writers)
				}
			}
		}
	}
}
