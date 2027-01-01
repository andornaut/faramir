package guard

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// These drive the hook through its real contract (a JSON payload on stdin, a
// JSON object on stdout) rather than calling decide() directly; the pipe
// harness is host_test's guardOutput.

// hookOutput runs the guard as Claude Code's hook and unwraps its envelope.
func hookOutput(t *testing.T, payload string) map[string]any {
	t.Helper()
	got := guardOutput(t, nil, payload)
	hook, _ := got["hookSpecificOutput"].(map[string]any)
	return hook
}

// wrappedCommand is the command in the tool input a rewrite handed back.
// Checked rather than asserted: what these tests are about is the shape of that
// answer, so a hook that returned another one has to fail as a test rather than
// as a panic in the middle of one.
func wrappedCommand(t *testing.T, hook map[string]any) string {
	t.Helper()
	updated, ok := hook["updatedInput"].(map[string]any)
	if !ok {
		t.Fatalf("no updatedInput: %v", hook)
	}
	command, ok := updated["command"].(string)
	if !ok {
		t.Fatalf("no command in updatedInput: %v", updated)
	}
	return command
}

// The quoting is put to the shell that will parse it: undoing it in Go passes
// just as well when nothing was escaped at all. An unescaped quote ends the word
// early, and what follows is parsed as shell rather than carried as text.
func TestTheQuotedCommandIsOneWordToARealShell(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh to parse the quoting with")
	}
	for _, original := range []string{
		`echo "it's" $HOME 'and' a\ space  # trailing comment`,
		"a'b",
		"'",
		// What the escaping is for: unescaped, the quote ends the word and the
		// rest is a command of its own.
		"'; echo broken-out; :'",
	} {
		got, rewritten := wrap(hosts["claude"], original, bashInput())
		if !rewritten {
			t.Fatalf("did not wrap %q", original)
		}
		arg, ok := strings.CutPrefix(got, "source "+wrapScript()+" ")
		if !ok {
			t.Fatalf("command = %q, want it to source the wrapper", got)
		}
		// printf writes its one argument and nothing else, so a word that ended
		// early comes back as a parse error, as another command's output, or as
		// the arguments concatenated: none of them is the string that went in.
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+arg).CombinedOutput()
		if err != nil {
			t.Errorf("a shell would not parse %q: %v (%s)", got, err, out)
			continue
		}
		if string(out) != original {
			t.Errorf("the shell reads the wrapped form of %q as %q", original, out)
		}
	}
}

// Only the form the rewrite emits is left alone; everything else below runs
// some part of itself uncovered if mistaken for one, its output reaching the
// transcript unredacted.
func TestOnlyTheEmittedFormIsLeftAlone(t *testing.T) {
	for _, tc := range []struct {
		command       string
		wantRewritten bool
	}{
		{"source " + wrapScript() + " 'ls -la'", false},
		{". " + wrapScript() + " 'ls -la'", false},
		// Naming the wrapper is not using it.
		{"cat " + wrapScript(), true},
		{"echo " + wrapScript() + "; ./leak.sh", true},
		{"cd /tmp && source " + wrapScript() + " x", true},
		// A pipe carries stdout, leaving stderr unredacted.
		{"echo hi | faramir redact", true},
		{"/usr/local/bin/faramir redact -- /bin/bash -lc x", true},
		{"faramir redact", true},
		// The redactor covers its own element, not what is chained after it.
		{"faramir redact -- true; ./leak.sh", true},
		{"faramir redact -- true && ./leak.sh", true},
		{"echo hi | faramir redact || ./leak.sh", true},
		{"faramir redact -- true & ./leak.sh", true},
		{"faramir redact -- true\n./leak.sh", true},
		// Merely naming it, which is what documentation and a grep do.
		{`echo "run faramir redact next"`, true},
		{"grep -r 'faramir redact' docs/", true},
	} {
		hook := hookOutput(t, bashCall(t, tc.command))
		if rewritten := hook != nil; rewritten != tc.wantRewritten {
			t.Errorf("%q rewritten = %v, want %v", tc.command, rewritten, tc.wantRewritten)
		}
	}
}

// The shape BashOutput actually arrives in: it names the shell it reads from
// and carries no command at all. The host lists it among the tools it runs
// commands through so the wrap step can skip it deliberately, and a shell tool
// with no command is otherwise the shape-changed case this denies. Denying it
// would stop the model reading anything a backgrounded command printed, which
// the redactor has already been through.
func TestBashOutputCarryingNoCommandIsLeftAlone(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"tool_name":  "BashOutput",
		"tool_input": map[string]any{"bash_id": "bash_1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hook := hookOutput(t, string(payload)); hook != nil {
		t.Errorf("BashOutput produced %v, want nothing said", hook)
	}
}

// BashOutput reads an already-running command's buffer, so there is nothing to
// wrap.
func TestBashOutputIsNotRewritten(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"tool_name":  "BashOutput",
		"tool_input": map[string]any{"command": "echo hi"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hook := hookOutput(t, string(payload)); hook != nil {
		t.Errorf("BashOutput produced %v, want no rewrite", hook)
	}
}

// run_in_background is the tool's own flag rather than shell syntax, so it is
// the one backgrounding case the rewrite cannot see in the command text. The
// trailing-"&" forms are TestABackgroundedCommandIsWrappedToStreamHoweverItEnds.
func TestARunInBackgroundCallIsStreamedNotCaptured(t *testing.T) {
	// The host backgrounds this one and reads its output later through
	// BashOutput, so the command is streamed through the redactor: no trailing
	// "&" of its own (the host adds the backgrounding), and BashOutput then sees
	// what the redactor already passed.
	payload, err := json.Marshal(map[string]any{
		"tool_name": "Bash",
		"tool_input": map[string]any{
			"command":           "npm run dev",
			"run_in_background": true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hook := hookOutput(t, string(payload))
	if hook == nil {
		t.Fatal("a run_in_background command was not rewritten")
	}
	updated, _ := hook["updatedInput"].(map[string]any)
	got, _ := updated["command"].(string)
	if !strings.Contains(got, "--stream ") {
		t.Errorf("run_in_background command not streamed: %q", got)
	}
	if strings.HasSuffix(got, " &") {
		t.Errorf("run_in_background command carried its own backgrounding: %q", got)
	}
}

// opencode version 2's shell tool spells the same flag "background".
func TestABackgroundCallOnAPluginHostIsStreamed(t *testing.T) {
	for _, tc := range []struct {
		background string
		want       bool
	}{{"true", true}, {"false", false}} {
		got := guardOutput(t, []string{"--host", "opencode"},
			`{"tool_name":"shell","tool_input":{"command":"npm run dev","background":`+tc.background+`}}`)
		updated, _ := got["tool_input"].(map[string]any)
		command, _ := updated["command"].(string)
		if strings.Contains(command, "--stream ") != tc.want {
			t.Errorf("background %s: command = %q, want streamed %v", tc.background, command, tc.want)
		}
		if updated["background"] != tc.want {
			t.Errorf("background = %v, want it carried through", updated["background"])
		}
	}
}

// eval re-parses the quoted command in isolation, so it fails the way it would
// have failed unwrapped rather than breaking the wrapper's own syntax.
func TestAnIncompleteCommandIsStillWrappedSafely(t *testing.T) {
	for _, command := range []string{`echo hi \\`, "make build &&", "ls |", "echo hi;"} {
		hook := hookOutput(t, bashCall(t, command))
		if hook == nil {
			t.Errorf("%q was not rewritten", command)
			continue
		}
		wrapped := wrappedCommand(t, hook)
		if !strings.HasPrefix(wrapped, "source ") {
			t.Errorf("%q produced %q", command, wrapped)
		}
	}
}
