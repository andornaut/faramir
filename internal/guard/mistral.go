package guard

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

const (
	mistralBash         = "file_system.bash"
	mistralProcessStart = "process.start"
)

func mistralHost() *host {
	return &host{
		shellTools:     []string{mistralBash, mistralProcessStart},
		wrapTool:       mistralBash,
		backgroundTool: mistralProcessStart,
		decode:         decodeMistralInput,
		inspectInput:   inspectMistralInput,
		refusesPaths:   true,
		deny:           denyPlain,
		rewrite: func(updated map[string]any) map[string]any {
			return map[string]any{
				"hook_specific_output": map[string]any{"tool_input": updated},
			}
		},
	}
}

func decodeMistralInput(data []byte) (*payload, error) {
	var event struct {
		Name string `json:"hook_event_name"`
	}
	if err := json.Unmarshal(data, &event); err != nil {
		return nil, err
	}
	p, err := decodeToolInput(data)
	if err != nil {
		return nil, err
	}
	if event.Name != "pre_tool" || p.ToolName == "" || !filepath.IsAbs(p.Cwd) || p.RawInput == nil {
		return nil, errors.New("invalid Mistral Vibe pre_tool payload")
	}
	return p, nil
}

func inspectMistralInput(p *payload, cwd string) string {
	switch p.ToolName {
	case "process.write":
		return "Blocked: Mistral Vibe cannot send unchecked input to a background process. Use a checked shell command or stop the background process."
	case mistralProcessStart:
		if env, present := p.RawInput["env"]; present {
			if vars, ok := env.(map[string]any); !ok || len(vars) != 0 {
				return "Blocked: a background process cannot override its startup environment. Set variables inside the checked command."
			}
		}
		if path, present := p.RawInput["cwd"]; present {
			return checkMistralPath(cwd, path)
		}
	case "file_system.read_file", "file_system.write_file", "file_system.edit":
		// Vibe's hook translates read and write to file_path. Edit already uses
		// file_path and applies a text replacement rather than a patch envelope.
		return checkMistralPath(cwd, p.RawInput["file_path"])
	}
	return ""
}

func checkMistralPath(cwd string, value any) string {
	path, ok := value.(string)
	if !ok || path == "" || strings.ContainsAny(path, "\r\n\x00") {
		return unreadablePayload
	}
	if pattern, denied := refusedSpelling(cwd, path); denied {
		return fileAdviceFor(pattern, path)
	}
	return ""
}
