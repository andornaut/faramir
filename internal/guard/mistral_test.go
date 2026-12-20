package guard

import (
	"fmt"
	"testing"
)

func mistralPayload(tool, input string) string {
	return fmt.Sprintf(`{"hook_event_name":"pre_tool","cwd":"/srv/project","tool_name":%q,"tool_input":%s}`, tool, input)
}

func TestMistralRewritesForegroundAndBackgroundCommands(t *testing.T) {
	for _, tc := range []struct {
		tool, input, flags, field string
		value                     any
	}{
		{mistralBash, `{"command":"echo ready","timeout":7}`, "", "timeout", float64(7)},
		{mistralProcessStart, `{"command":"echo ready","cwd":"subdir","env":{}}`, " --stream", "cwd", "subdir"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			got := runGuard(t, "mistral", mistralPayload(tc.tool, tc.input))
			specific, _ := got["hook_specific_output"].(map[string]any)
			input, _ := specific["tool_input"].(map[string]any)
			want := "source " + wrapScript() + tc.flags + " 'echo ready'"
			if input["command"] != want || input[tc.field] != tc.value || got["decision"] != nil {
				t.Fatalf("rewrite = %v, want command %s and %s = %v", got, want, tc.field, tc.value)
			}
			if got := guardOutput(t, []string{"--host", "mistral", "--deny-only"}, mistralPayload(tc.tool, tc.input)); got != nil {
				t.Fatalf("deny-only emitted a rewrite: %v", got)
			}
		})
	}
}

func TestMistralRefusesProtectedShellAndFileTargets(t *testing.T) {
	for _, tc := range []struct{ tool, input string }{
		{mistralBash, `{"command":"cat /etc/faramir/age.key"}`},
		{mistralProcessStart, `{"command":"cat /etc/faramir/age.key"}`},
		{mistralProcessStart, `{"command":"echo ready","cwd":"../../etc/other/../faramir"}`},
		{"file_system.read_file", `{"file_path":"/etc/faramir/age.key","offset":0,"limit":10}`},
		{"file_system.write_file", `{"file_path":"../../etc/faramir/name with spaces","content":"value"}`},
		{"file_system.edit", `{"file_path":"../../etc/other/../faramir/age.key","old_string":"old","new_string":"new","replace_all":false}`},
	} {
		t.Run(tc.tool+" "+tc.input, func(t *testing.T) {
			got := runGuard(t, "mistral", mistralPayload(tc.tool, tc.input))
			if got["decision"] != denyDecision || got["reason"] == nil {
				t.Fatalf("expected a native denial, got %v", got)
			}
			got = guardOutput(t, []string{"--host", "mistral", "--deny-only"}, mistralPayload(tc.tool, tc.input))
			if got["decision"] != denyDecision {
				t.Fatalf("deny-only missed a native denial: %v", got)
			}
		})
	}
}

func TestMistralChecksNativeHooksAndBackgroundInput(t *testing.T) {
	for _, payload := range []string{
		`{"hook_event_name":"post_tool","cwd":"/srv/project","tool_name":"file_system.bash","tool_input":{"command":"echo ready"}}`,
		mistralPayload(mistralBash, `{"description":"Missing command"}`),
		mistralPayload(mistralProcessStart, `{"command":"echo ready","env":{"EXAMPLE":"value"}}`),
		mistralPayload("process.write", `{"processId":"process-1","text":"some input"}`),
	} {
		if got := runGuard(t, "mistral", payload); got["decision"] != denyDecision {
			t.Fatalf("wanted native denial, got %v", got)
		}
	}

	for _, payload := range []string{
		mistralPayload("file_system.edit", `{"file_path":"README.md","old_string":"word","new_string":"new prose"}`),
		mistralPayload("process.output", `{"processId":"process-1","cursor":0}`),
		mistralPayload("process.stop", `{"processId":"process-1"}`),
	} {
		if got := runGuard(t, "mistral", payload); got != nil {
			t.Fatalf("wanted passthrough, got %v", got)
		}
	}
}
