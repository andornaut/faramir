package agentcfg

import (
	"bytes"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

const mistralHookBegin = "# BEGIN faramir: mistral hook"
const mistralInlineBegin = "# BEGIN faramir: mistral inline hook"
const mistralInlineEnd = "# END faramir: mistral inline hook"

// TOML decoding confirms that a candidate extends the root hooks array.
var mistralArrayStart = regexp.MustCompile(`(?m)^[ \t]*(?:hooks|"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*')[ \t]*=[ \t]*\[`)

const mistralHookEnd = "# END faramir: mistral hook"

// MergeConfig updates the part of a shared configuration owned by faramir.
func (file File) MergeConfig(existing, rendered []byte, wrote []string) ([]byte, error) {
	if file.MergeTOML {
		return mergeMistralHooks(existing, rendered)
	}
	return MergeJSON(existing, rendered, wrote)
}

func mergeMistralHooks(existing, rendered []byte) ([]byte, error) {
	base, err := WithoutMistralHooks(existing)
	if err != nil {
		return nil, err
	}
	start, end, inline, err := mistralHookSpan(existing)
	if err != nil {
		return nil, err
	}
	if start >= 0 {
		if inline {
			rendered = inlineMistralHook(rendered)
		}
		return checkedMistralMerge(slices.Concat(existing[:start], rendered, existing[end:]), base)
	}

	var current any
	meta, err := toml.Decode(string(base), &current)
	if err != nil {
		return nil, errors.New("invalid Vibe hooks TOML")
	}
	if meta.Type("hooks") == "Array" {
		return mergeMistralInline(base, inlineMistralHook(rendered))
	}
	if len(base) > 0 && !bytes.HasSuffix(base, []byte("\n")) {
		base = append(base, '\n')
	}
	return checkedMistralMerge(slices.Concat(base, rendered), base)
}

func checkedMistralMerge(result, base []byte) ([]byte, error) {
	stripped, err := WithoutMistralHooks(result)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(stripped, base) {
		return nil, errors.New("hook merge would change unrelated Vibe TOML")
	}
	return result, nil
}

func mergeMistralInline(base, hook []byte) ([]byte, error) {
	for _, candidate := range mistralArrayStart.FindAllIndex(base, -1) {
		at := candidate[1]
		result := slices.Concat(base[:at], hook, base[at:])
		if merged, err := checkedMistralMerge(result, base); err == nil {
			return merged, nil
		}
	}
	return nil, errors.New("could not locate the Vibe hooks array safely")
}

// Both owned templates render one table of single-line assignments. The
// template escapes TOML values before those assignments are joined here.
func inlineMistralHook(rendered []byte) []byte {
	var fields []string
	for line := range strings.Lines(string(rendered)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "[[hooks]]" {
			continue
		}
		fields = append(fields, line)
	}
	return []byte("\n" + mistralInlineBegin + "\n{" + strings.Join(fields, ", ") +
		"},\n" + mistralInlineEnd + "\n")
}

// WithoutMistralHooks removes only a marked hook with a reserved name. A
// colliding name outside the block requires the operator to resolve ownership.
func WithoutMistralHooks(existing []byte) ([]byte, error) {
	current, hooks, err := decodeMistralTOML(existing)
	if err != nil {
		return nil, err
	}
	start, end, inline, err := mistralHookSpan(existing)
	if err != nil {
		return nil, err
	}
	if start < 0 {
		if slices.ContainsFunc(hooks, reservedMistralName) {
			return nil, errors.New("unmarked hook uses a reserved faramir name")
		}
		return bytes.Clone(existing), nil
	}

	fragment := existing[start:end]
	if inline {
		fragment = slices.Concat([]byte("hooks = ["), fragment, []byte("]"))
	}
	block, owned, err := decodeMistralTOML(fragment)
	if err != nil || len(block) != 0 || len(owned) != 1 || !reservedMistralName(owned[0]) {
		return nil, errors.New("invalid managed faramir hook block")
	}
	trimmed := slices.Concat(existing[:start], existing[end:])
	rest, foreign, err := decodeMistralTOML(trimmed)
	if err != nil || slices.ContainsFunc(foreign, reservedMistralName) {
		return nil, errors.New("invalid TOML or duplicate faramir hook outside the managed block")
	}
	if !reflect.DeepEqual(current, rest) || !slices.EqualFunc(
		slices.DeleteFunc(hooks, reservedMistralName), foreign,
		func(a, b map[string]any) bool { return reflect.DeepEqual(a, b) }) || len(hooks) != len(foreign)+1 {
		return nil, errors.New("managed faramir markers do not enclose exactly one TOML hook")
	}
	return trimmed, nil
}

func reservedMistralName(hook map[string]any) bool {
	name, _ := hook["name"].(string)
	return name == "faramir-account" || name == "faramir-project"
}

func decodeMistralTOML(data []byte) (map[string]any, []map[string]any, error) {
	document := map[string]any{}
	if _, err := toml.Decode(string(data), &document); err != nil {
		return nil, nil, errors.New("invalid Vibe hooks TOML")
	}
	var entries struct {
		Hooks []map[string]any `toml:"hooks"`
	}
	if _, err := toml.Decode(string(data), &entries); err != nil {
		return nil, nil, errors.New("expected a list of Vibe hook tables")
	}
	delete(document, "hooks")
	return document, entries.Hooks, nil
}

func mistralHookSpan(data []byte) (start, end int, inline bool, err error) {
	start, end = -1, -1
	offset := 0
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		marker := string(bytes.TrimRight(line, "\r\n"))
		switch marker {
		case mistralHookBegin, mistralInlineBegin:
			if start >= 0 || end >= 0 {
				return -1, -1, false, errors.New("duplicate faramir hook markers")
			}
			start = offset
			inline = marker == mistralInlineBegin
			if inline {
				// Remove the inserted newline to restore the original array.
				if start < 2 || data[start-1] != '\n' || data[start-2] != '[' {
					return -1, -1, false, errors.New("misplaced inline faramir hook marker")
				}
				start--
			}
		case mistralHookEnd, mistralInlineEnd:
			if start < 0 || end >= 0 || inline != (marker == mistralInlineEnd) {
				return -1, -1, false, errors.New("misplaced faramir hook marker")
			}
			end = offset + len(line)
		}
		offset += len(line)
	}
	if start >= 0 && end < 0 {
		return -1, -1, false, errors.New("missing faramir hook end marker")
	}
	return start, end, inline, nil
}
