package agentcfg

import (
	"bytes"
	"errors"
	"reflect"
	"slices"

	"github.com/BurntSushi/toml"
)

const mistralHookBegin = "# BEGIN faramir: mistral hook"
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
	start, end, err := mistralHookSpan(existing)
	if err != nil {
		return nil, err
	}
	var result []byte
	if start >= 0 {
		result = slices.Concat(existing[:start], rendered, existing[end:])
	} else {
		if len(base) > 0 && !bytes.HasSuffix(base, []byte("\n")) {
			base = append(base, '\n')
		}
		result = append(base, rendered...)
	}
	if _, err := WithoutMistralHooks(result); err != nil {
		return nil, err
	}
	return result, nil
}

// WithoutMistralHooks removes only a marked hook with a reserved name. A
// colliding name outside the block requires the operator to resolve ownership.
func WithoutMistralHooks(existing []byte) ([]byte, error) {
	current, hooks, err := decodeMistralTOML(existing)
	if err != nil {
		return nil, err
	}
	start, end, err := mistralHookSpan(existing)
	if err != nil {
		return nil, err
	}
	if start < 0 {
		if slices.ContainsFunc(hooks, reservedMistralName) {
			return nil, errors.New("unmarked hook uses a reserved faramir name")
		}
		return bytes.Clone(existing), nil
	}

	block, owned, err := decodeMistralTOML(existing[start:end])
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
	var entries struct{ Hooks []map[string]any }
	if _, err := toml.Decode(string(data), &entries); err != nil {
		return nil, nil, errors.New("Vibe hooks must be a list of tables")
	}
	delete(document, "hooks")
	return document, entries.Hooks, nil
}

func mistralHookSpan(data []byte) (start, end int, err error) {
	start, end = -1, -1
	offset := 0
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		switch string(bytes.TrimRight(line, "\r\n")) {
		case mistralHookBegin:
			if start >= 0 || end >= 0 {
				return -1, -1, errors.New("duplicate faramir hook markers")
			}
			start = offset
		case mistralHookEnd:
			if start < 0 || end >= 0 {
				return -1, -1, errors.New("misplaced faramir hook marker")
			}
			end = offset + len(line)
		}
		offset += len(line)
	}
	if start >= 0 && end < 0 {
		return -1, -1, errors.New("missing faramir hook end marker")
	}
	return start, end, nil
}
