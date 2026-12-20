package agentcfg

import (
	"bytes"
	"strings"
	"testing"
)

func TestMistralHookMergePreservesOtherHooks(t *testing.T) {
	target := Targets["mistral"]
	for _, file := range []File{target.Files[0], target.AccountFiles[0]} {
		t.Run(file.Asset, func(t *testing.T) {
			rendered, err := AssetFor(target, file, "")
			if err != nil {
				t.Fatal(err)
			}
			const operator = "# Coordination hooks\n[[hooks]]\nname = \"coordination\"\ntype = \"session_start\"\ncommand = \"ck session\"\n"
			existing := []byte(operator)
			merged, err := file.MergeConfig(existing, rendered, nil)
			if err != nil || !bytes.HasPrefix(merged, existing) {
				t.Fatalf("merge changed unrelated hooks: %v", err)
			}
			if !bytes.Contains(merged, []byte("strict = true")) ||
				!bytes.Contains(merged, []byte("guard --host mistral")) {
				t.Fatal("merge omitted the strict Vibe guard")
			}
			if got, want := bytes.Contains(merged, []byte("--deny-only")), file.Asset == target.AccountFiles[0].Asset; got != want {
				t.Errorf("deny-only = %v, want %v", got, want)
			}
			repeat, err := file.MergeConfig(merged, rendered, nil)
			if err != nil || !bytes.Equal(merged, repeat) {
				t.Fatalf("repeat changed installed hooks: %v", err)
			}
			got, err := file.Without(merged)
			if err != nil || !bytes.Equal(got, existing) {
				t.Fatalf("removal changed unrelated hooks: %v", err)
			}
		})
	}
}

func TestMistralHooksRefuseAmbiguousOwnership(t *testing.T) {
	for _, input := range []string{
		"[[hooks]",
		"[[hooks]]\nname = \"faramir-project\"\n",
		mistralHookBegin + "\n[[hooks]]\nname = \"faramir-project\"\n",
		mistralHookBegin + "\n[[hooks]]\nname = \"operator\"\n" + mistralHookEnd,
		"notes = \"\"\"\n" + mistralHookBegin + "\n[[hooks]]\nname = \"faramir-project\"\n" + mistralHookEnd + "\n\"\"\"",
	} {
		if _, err := WithoutMistralHooks([]byte(input)); err == nil {
			t.Errorf("accepted ambiguous document beginning %q", strings.Split(input, "\n")[0])
		}
	}
}
