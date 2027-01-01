package agentcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/layouttest"
)

// codexRegistration is the document and command one half of the Codex enrolment
// registers, with the guard in binDir.
func codexRegistration(t *testing.T, asset, binDir string) ([]byte, string) {
	t.Helper()
	data, err := RenderData(asset, PluginData{BinDir: binDir, Layout: layouttest.Layout()})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Hooks struct {
			PreToolUse []struct {
				Hooks []struct {
					Command string `json:"command"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return data, doc.Hooks.PreToolUse[0].Hooks[0].Command
}

var codexHookAssets = []string{"agent/codex/hooks.json.tmpl", "agent/codex/hooks.tree.json.tmpl"}

// Codex runs the call when a hook fails, except on exit 2 with a reason on
// stderr.
func TestTheCodexHooksBlockWhenTheGuardFails(t *testing.T) {
	t.Parallel()
	for _, asset := range codexHookAssets {
		for name, tc := range map[string]struct {
			script string
			want   string
			blocks bool
		}{
			"missing":               {blocks: true},
			"exits nonzero":         {script: "exit 1", blocks: true},
			"partial, then failure": {script: "printf '{\"hook'; exit 1", blocks: true},
			"hangs":                 {script: "trap '' TERM; sleep 30", blocks: true},
			"silent":                {script: "cat >/dev/null"},
			"answers from stdin":    {script: "cat", want: `{"a":"it's \\n $x"}`},
		} {
			t.Run(asset+"/"+name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				if tc.script != "" {
					body := "#!/bin/sh\n" + tc.script + "\n"
					if err := os.WriteFile(filepath.Join(dir, "faramir"), []byte(body), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				_, command := codexRegistration(t, asset, dir)
				command = guardLimit.ReplaceAllString(command, "timeout -s KILL 1 ")
				cmd := exec.CommandContext(t.Context(), "sh", "-c", command)
				cmd.Stdin = strings.NewReader(tc.want)
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err := cmd.Run()
				if !tc.blocks {
					if err != nil || stdout.String() != tc.want {
						t.Errorf("answer = %q (%v), want the guard's own %q", stdout.String(), err, tc.want)
					}
					return
				}
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 2 || stdout.Len() != 0 ||
					!strings.Contains(stderr.String(), "the guard did not answer") {
					t.Errorf("err = %v, stdout = %q, stderr = %q, want exit 2 with a reason",
						err, stdout.String(), stderr.String())
				}
			})
		}
	}
}

// A second init or enrolment replaces the hook, whichever command the file
// carries.
func TestTheCodexHookIsReplacedRatherThanRepeated(t *testing.T) {
	for _, asset := range codexHookAssets {
		ours, command := codexRegistration(t, asset, "/usr/local/bin")
		for _, existing := range []string{"/usr/local/bin/faramir guard --host codex", command} {
			merged, err := MergeJSON([]byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[`+
				`{"type":"command","command":`+jsonString(existing)+`}]}]}}`), ours, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(string(merged), "guard --host codex"); got != 1 {
				t.Errorf("%s: %d faramir hooks after replacing %q, want 1", asset, got, existing)
			}
		}
	}
}
