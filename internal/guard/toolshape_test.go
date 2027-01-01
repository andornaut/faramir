package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

// A dialect that flattens the call must refuse a payload naming no tool, or a
// renamed key upstream leaves every call answered with silence.
func TestAPayloadNamingNoToolIsRefusedInTheFlatDialect(t *testing.T) {
	for _, host := range []string{"claude", "codex", "opencode", "kilocode", "pi", "pi-roam"} {
		for _, body := range []string{
			`{}`,
			`{"tool_name":"","tool_input":{"command":"ls"}}`,
			`{"toolName":"Bash","toolInput":{"command":"ls"}}`,
		} {
			if got := guardOutput(t, []string{"--host", host}, body); got == nil {
				t.Errorf("%s: %s was let through", host, body)
			}
		}
	}
}

// opencode's patch tool, apply_patch in version 1 and patch in version 2, names
// its files in the patch text rather than in an argument of their own.
func TestAPluginHostsPatchIsRefusedTheFilesItNames(t *testing.T) {
	for _, tc := range []struct {
		name, cwd, text string
		denied          bool
	}{
		{"a declared path", "", "*** Begin Patch\n*** Add File: /etc/faramir/age.key\n+x\n*** End Patch", true},
		{"the last of several", "", "*** Begin Patch\n*** Delete File: a\n*** Update File: b\n" +
			"*** Move to: /etc/faramir/age.key\n*** End Patch", true},
		{"a relative path", "/etc", "*** Begin Patch\n*** Delete File: faramir/age.key\n*** End Patch", true},
		{"no file this can read", "", "*** Begin Patch\n*** End Patch", true},
		{"an ordinary file", "/srv", "*** Begin Patch\n*** Add File: a.txt\n" +
			"+see /etc/faramir/age.key\n*** End Patch", false},
	} {
		for _, tool := range []string{"apply_patch", "patch"} {
			body, err := json.Marshal(map[string]any{
				"tool_name": tool, "cwd": tc.cwd, "tool_input": map[string]any{"patchText": tc.text},
			})
			if err != nil {
				t.Fatal(err)
			}
			got := guardOutput(t, []string{"--host", "opencode"}, string(body))
			if denied := got["decision"] == denyDecision; denied != tc.denied {
				t.Errorf("%s, %s: answer = %v, want denied %v", tool, tc.name, got, tc.denied)
			}
		}
	}
}

// A patch field beside a command does not stand in for the command's own checks.
func TestAPatchFieldDoesNotExemptACommand(t *testing.T) {
	got := guardOutput(t, []string{"--host", "opencode"},
		`{"tool_name":"shell","tool_input":{"command":"ls","patchText":"*** Add File: a.txt"}}`)
	if got["decision"] != "rewrite" {
		t.Errorf("a command beside a patch field was not rewritten: %v", got)
	}
}

// An editor tool names its verb under "command" and its file under another
// key, so the file is asked about whether or not a command is carried.
func TestAPathBesideACommandFieldIsStillRefused(t *testing.T) {
	const age = `"path":"/etc/faramir/age.key"`
	for _, tc := range []struct{ host, body string }{
		{"claude", `{"tool_name":"mcp__editor__edit","tool_input":{"command":"view",` + age + `}}`},
		{"codex", `{"tool_name":"mcp__editor__edit","tool_input":{"command":"view",` + age + `}}`},
		{"opencode", `{"tool_name":"editor","tool_input":{"command":"view",` + age + `}}`},
		{"agy", `{"toolCall":{"name":"editor","args":{"CommandLine":"view",` + age + `}}}`},
		{"mistral", `{"hook_event_name":"pre_tool","tool_name":"mcp.editor","cwd":"/srv",` +
			`"tool_input":{"command":"view",` + age + `}}`},
	} {
		got := guardOutput(t, []string{"--host", tc.host}, tc.body)
		text, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), denyDecision) {
			t.Errorf("%s: a declared path beside a command was not refused: %s", tc.host, text)
		}
	}
	// The command itself is left to the command rules, so a path-shaped one is
	// still rewritten rather than read as a file argument.
	got := guardOutput(t, []string{"--host", "opencode"},
		`{"tool_name":"bash","tool_input":{"command":"/usr/bin/true"}}`)
	if got["decision"] != "rewrite" {
		t.Errorf("a path-shaped command was not rewritten: %v", got)
	}
}
