package install

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
)

// Pi Roam's plugin answers through two hooks, before a tool call and after it.
// guard.ts holds both and imports nothing from Pi Roam, so node runs the shipped
// file. The driver takes a list of steps, state being kept between calls.
const piRoamDriver = `
import { pathToFileURL } from "node:url"

const [, , modulePath] = process.argv
const { beforeTool, afterTool } = await import(pathToFileURL(modulePath).href)
const answers = []
for (const step of JSON.parse(process.env.STEPS)) {
  const answer = step.result
    ? await afterTool(step.result)
    : await beforeTool({ name: step.tool, arguments: step.input }, step.place ?? { cwd: "/srv/app", remote: false })
  answers.push(answer ?? null)
}
console.log(JSON.stringify(answers))
`

// piRoamCLI stands in for the installed binary. As the guard it logs its payload
// and refuses one naming "forbidden", or prints the reply file where there is
// one. As the redactor it replaces one value.
const piRoamCLI = `#!/bin/sh
dir=$(dirname "$0")
if [ "$1" = redact ]; then
  [ -e "$dir/redact-killed" ] && kill -KILL $$
  [ -e "$dir/redact-status" ] && exit "$(cat "$dir/redact-status")"
  [ -e "$dir/redact-short" ] && exec head -c 5
  exec sed 's/hunter2/TOKEN/g'
fi
payload=$(cat)
printf '%s %s\n' "$*" "$payload" >>"$dir/asked"
[ -e "$dir/guard-killed" ] && kill -KILL $$
[ -e "$dir/guard-status" ] && exit "$(cat "$dir/guard-status")"
if [ -e "$dir/reply" ]; then cat "$dir/reply"; exit 0; fi
case $payload in *forbidden*) printf '{"decision":"deny","reason":"key material"}' ;; esac
`

type piRoamStep struct {
	Tool   string         `json:"tool,omitempty"`
	Input  map[string]any `json:"input,omitempty"`
	Place  map[string]any `json:"place,omitempty"`
	Result map[string]any `json:"result,omitempty"`
}

type piRoamRig struct{ dir string }

func newPiRoamRig(t *testing.T) *piRoamRig {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	body, err := agentcfg.RenderData("agent/pi-roam/guard.ts.tmpl", agentcfg.PluginData{
		BinDir: dir, Agent: "pi-roam", Path: "/usr/local/libexec/faramir/pi-roam/faramir/guard.ts",
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "guard.mjs"), string(body), 0o644)
	write(t, filepath.Join(dir, "driver.mjs"), piRoamDriver, 0o644)
	write(t, filepath.Join(dir, "faramir"), piRoamCLI, 0o755)
	return &piRoamRig{dir: dir}
}

func (r *piRoamRig) set(t *testing.T, name, body string) {
	t.Helper()
	write(t, filepath.Join(r.dir, name), body, 0o644)
}

func (r *piRoamRig) asked(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(r.dir, "asked"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func (r *piRoamRig) run(t *testing.T, steps ...piRoamStep) []map[string]any {
	t.Helper()
	encoded, err := json.Marshal(steps)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", filepath.Join(r.dir, "driver.mjs"), filepath.Join(r.dir, "guard.mjs"))
	cmd.Env = append(os.Environ(), "STEPS="+string(encoded))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("driver failed: %v\n%s", err, out)
	}
	var got []map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("driver printed %q: %v", out, err)
	}
	return got
}

func jsonOf(t *testing.T, value any) string {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// The two advices a call blocked without a decision ends with.
const (
	retryAdvice = "This may be temporary: make the call again."
	stopAdvice  = "Do not make the call again: tell the operator."
)

func blockOf(answer map[string]any) string {
	reason, _ := answer["block"].(string)
	return reason
}

const piRoamRewrite = `{"decision":"rewrite","tool_input":{"command":"source wrap.sh 'printenv'","timeout":5}}`

func TestPiRoamRewritesAndBlocks(t *testing.T) {
	rig := newPiRoamRig(t)
	got := rig.run(t,
		piRoamStep{Tool: "read", Input: map[string]any{"path": "main.go"}},
		piRoamStep{Tool: "read", Input: map[string]any{"path": "forbidden"}})
	if got[0] != nil {
		t.Errorf("a call the guard left alone was changed: %v", got[0])
	}
	if blockOf(got[1]) != "key material" {
		t.Errorf("block = %v, want the guard's own reason", got[1])
	}
	// The agent's directory reaches the guard: the worker does not run in it.
	if asked := rig.asked(t); !strings.Contains(asked, "guard --host pi-roam") || !strings.Contains(asked, `"cwd":"/srv/app"`) {
		t.Errorf("the guard was asked %s", asked)
	}

	rig.set(t, "reply", piRoamRewrite)
	bash := map[string]any{"command": "printenv", "timeout": 5}
	got = rig.run(t,
		piRoamStep{Tool: "bash", Input: bash},
		piRoamStep{Tool: "bash", Input: bash, Place: map[string]any{"cwd": "/srv/app", "remote": true}},
		piRoamStep{Tool: "mcp__db__query", Input: map[string]any{"command": "SELECT 1"}})
	args, _ := got[0]["arguments"].(map[string]any)
	if args["command"] != "source wrap.sh 'printenv'" || args["timeout"] != float64(5) {
		t.Errorf("arguments = %v, want the rewrite with every field", got[0])
	}
	if got[1] != nil {
		t.Errorf("a command on a machine with no wrapper was rewritten: %v", got[1])
	}
	if got[2] != nil {
		t.Errorf("an MCP server's command was rewritten for a shell: %v", got[2])
	}
}

func TestPiRoamFailsClosedBeforeACall(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"the guard exits non-zero":            {"guard-status": "3"},
		"the answer is not JSON":              {"reply": "not json"},
		"the answer is null":                  {"reply": "null"},
		"the decision is unknown":             {"reply": `{"decision":"levitate"}`},
		"a rewrite names no command":          {"reply": `{"decision":"rewrite"}`},
		"a rewrite's tool_input is a string":  {"reply": `{"decision":"rewrite","tool_input":"oops"}`},
		"the guard refuses without a reason":  {"reply": `{"decision":"deny"}`},
		"the guard is killed":                 {"guard-killed": ""},
		"the guard's binary is not installed": nil,
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPiRoamRig(t)
			for file, body := range files {
				rig.set(t, file, body)
			}
			if files == nil {
				if err := os.Remove(filepath.Join(rig.dir, "faramir")); err != nil {
					t.Fatal(err)
				}
			}
			got := rig.run(t, piRoamStep{Tool: "bash", Input: map[string]any{"command": "echo hello"}})
			reason := blockOf(got[0])
			if reason == "" {
				t.Fatalf("the call was not blocked: %v", got[0])
			}
			want := stopAdvice
			switch name {
			case "the guard is killed":
				want = retryAdvice
			case "the guard refuses without a reason":
				want = ""
			}
			if !strings.Contains(reason, want) {
				t.Errorf("reason = %q, want it to end with %q", reason, want)
			}
		})
	}
	rig := newPiRoamRig(t)
	if got := rig.run(t, piRoamStep{Tool: "bash", Input: map[string]any{}}); blockOf(got[0]) == "" {
		t.Errorf("a shell call with no command was not blocked: %v", got[0])
	}
}

// Text typed into a terminal is checked as the shell will read it, and never
// rewritten: the shell need not be the one the wrapper is written for.
func TestPiRoamChecksTypedTerminalInput(t *testing.T) {
	const send, open = "pi__terminals__tools__send", "pi__terminals__tools__open"
	keys := func(window any, keys ...any) piRoamStep {
		return piRoamStep{Tool: send, Input: map[string]any{"window": window, "keys": keys}}
	}
	for _, tc := range []struct {
		name  string
		steps []piRoamStep
		block bool
	}{
		{"a command opened with", []piRoamStep{{Tool: open, Input: map[string]any{"command": "cat forbidden"}}}, true},
		{"the directory opened in", []piRoamStep{{Tool: open, Input: map[string]any{"command": "ls", "cwd": "/forbidden"}}}, true},
		{"one send", []piRoamStep{keys(1, "cat forbidden", "Enter")}, true},
		{"a word split across elements", []piRoamStep{keys(1, "cat forb", "idden", "Enter")}, true},
		{"a word split across sends", []piRoamStep{keys(1, "cat forb"), keys(1, "idden", "Enter")}, true},
		{"a corrected word", []piRoamStep{keys(1, "cat forbx"), keys(1, "BSpace", "idden")}, true},
		{"two windows", []piRoamStep{keys(1, "cat forb"), keys(2, "idden", "Enter")}, false},
		{"a finished line", []piRoamStep{keys(1, "cat forb", "Enter"), keys(1, "idden", "Enter")}, false},
		{"an abandoned line", []piRoamStep{keys(1, "cat forb", "C-c"), keys(1, "idden", "Enter")}, false},
		{"an ordinary command", []piRoamStep{keys(1, "ls -la", "Enter")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := newPiRoamRig(t).run(t, tc.steps...)
			if last := got[len(got)-1]; (blockOf(last) != "") != tc.block {
				t.Errorf("answer = %v, want blocked = %v", last, tc.block)
			}
		})
	}

	rig := newPiRoamRig(t)
	rig.set(t, "reply", piRoamRewrite)
	got := rig.run(t, keys(1, "printenv", "Enter"),
		piRoamStep{Tool: open, Input: map[string]any{"command": "printenv"}})
	if got[0] != nil || got[1] != nil {
		t.Errorf("typed text was changed: %v", got)
	}
}

func TestPiRoamRefusesToTurnItselfOff(t *testing.T) {
	const tool = "pi__control__plugins__switch"
	got := newPiRoamRig(t).run(t,
		piRoamStep{Tool: tool, Input: map[string]any{"plugins": []any{"faramir"}, "on": false}},
		piRoamStep{Tool: tool, Input: map[string]any{"plugins": []any{"acme.polls"}, "on": false}},
		piRoamStep{Tool: tool, Input: map[string]any{"plugins": []any{"faramir"}, "on": true}})
	if blockOf(got[0]) == "" {
		t.Error("an agent could turn off its own guard")
	}
	if got[1] != nil || got[2] != nil {
		t.Errorf("another switch was refused: %v", got[1:])
	}
}

func TestPiRoamRedactsEveryPartOfAResult(t *testing.T) {
	image := map[string]any{"type": "image", "mimeType": "image/png", "data": "hunter2"}
	got := newPiRoamRig(t).run(t,
		piRoamStep{Result: map[string]any{
			"output":           []any{map[string]any{"type": "text", "text": "a\nhunter2\n"}, image},
			"structuredOutput": map[string]any{"hunter2": []any{"x hunter2", 7, nil, true, ""}},
			"details":          map[string]any{"log": "hunter2"},
			"diagnostics":      []any{map[string]any{"message": "hunter2"}},
			"usage":            map[string]any{"cost": 1},
		}},
		piRoamStep{Result: map[string]any{"output": []any{map[string]any{"type": "text", "text": "clean"}}}},
		piRoamStep{Result: map[string]any{"isError": false}})
	want := map[string]any{
		"output":           []any{map[string]any{"type": "text", "text": "a\nTOKEN\n"}, image},
		"structuredOutput": map[string]any{"TOKEN": []any{"x TOKEN", float64(7), nil, true, ""}},
		"details":          map[string]any{"log": "TOKEN"},
		"diagnostics":      []any{map[string]any{"message": "TOKEN"}},
		"usage":            map[string]any{"cost": float64(1)},
	}
	gotJSON := jsonOf(t, got[0])
	wantJSON := jsonOf(t, want)
	if gotJSON != wantJSON {
		t.Errorf("result = %s\nwant %s", gotJSON, wantJSON)
	}
	// Pi Roam drops its notice of truncated output when a hook returns a result.
	if got[1] != nil || got[2] != nil {
		t.Errorf("a result with nothing to redact was replaced: %v", got[1:])
	}
}

// Pi Roam keeps the original result when this hook throws, so every failure has
// to come back as a result without the text.
func TestPiRoamWithholdsAResultItCannotRedact(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"redact exits non-zero":            {"redact-status": "1"},
		"the broker did not answer":        {"redact-status": "69"},
		"the broker was busy":              {"redact-status": "75"},
		"redact is killed":                 {"redact-killed": ""},
		"redact answers with less text":    {"redact-short": ""},
		"redact's binary is not installed": nil,
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPiRoamRig(t)
			for file, body := range files {
				rig.set(t, file, body)
			}
			if files == nil {
				if err := os.Remove(filepath.Join(rig.dir, "faramir")); err != nil {
					t.Fatal(err)
				}
			}
			got := rig.run(t, piRoamStep{Result: map[string]any{
				"output":           []any{map[string]any{"type": "text", "text": "value hunter2"}},
				"structuredOutput": "hunter2", "details": "hunter2", "diagnostics": []any{"hunter2"},
			}})
			body := jsonOf(t, got[0])
			if strings.Contains(body, "hunter2") || !strings.Contains(body, "result withheld") || got[0]["isError"] != true {
				t.Errorf("result = %s, want it withheld as an error", body)
			}
			want := "Tell the operator."
			switch name {
			case "the broker did not answer", "the broker was busy", "redact is killed":
				want = "repeat it only if running it twice is safe"
			}
			if !strings.Contains(body, "The call has already run.") || !strings.Contains(body, want) {
				t.Errorf("result = %s, want it to say the call ran and %q", body, want)
			}
		})
	}
}
