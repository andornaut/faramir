package guard

import (
	"strings"
	"testing"
)

// A compound line refused for one of its commands has to say which one. A hook
// answers for the whole tool call, so one refused segment refuses the batch, and
// an agent told only the pattern rewrites whichever part it guesses. The guess
// goes to the wrong half often enough that the rule gets reported as a false
// positive against a command it never matched.
func TestARefusalNamesTheCommandThatMatched(t *testing.T) {
	const command = `grep -ril password roles/ | head -10; echo mid; cat /etc/faramir/age.key`
	match, denied := matchCommand(command)
	if !denied {
		t.Fatal("the line should be refused for its last command")
	}
	got := match.segment
	if !strings.Contains(got, "age.key") {
		t.Errorf("the refusal should name the command reading the key, got %q", got)
	}
	for _, innocent := range []string{"head", "echo mid", "grep"} {
		if strings.Contains(got, innocent) {
			t.Errorf("the refusal named %q, which matched nothing: %q", innocent, got)
		}
	}
}

// One command in the line: the pattern is the whole answer already, and quoting
// the line back at the agent adds nothing it does not have.
func TestASingleCommandRefusalNamesNoSegment(t *testing.T) {
	const command = "cat /etc/faramir/age.key"
	match, denied := matchCommand(command)
	if !denied {
		t.Fatal("reading the config directory should be refused")
	}
	if got := match.segment; got != "" {
		t.Errorf("a one-command line needs no segment named, got %q", got)
	}
}

func TestAllowedLineHasNoRefusalDetails(t *testing.T) {
	match, denied := matchCommand("echo one; echo two")
	if denied || match != (commandMatch{}) {
		t.Errorf("unexpected refusal details: %+v", match)
	}
}

// The program a segment runs, which decides whether a patch envelope is examined
// at all. A shell needs no separator before a redirection, so cutting the first
// word on a space alone left `apply_patch<<'EOF'` reading as a program of that
// name and its envelope unread.
func TestFirstWordEndsAtMoreThanASpace(t *testing.T) {
	for _, tc := range []struct{ segment, want string }{
		{"apply_patch", "apply_patch"},
		{"apply_patch 'x'", "apply_patch"},
		{"apply_patch\t'x'", "apply_patch"},
		{"apply_patch<<'EOF'", "apply_patch"},
		{"apply_patch>out", "apply_patch"},
		{"apply_patch<in", "apply_patch"},
		{"  apply_patch  ", "apply_patch"},
		{"/usr/bin/apply_patch<<'EOF'", "/usr/bin/apply_patch"},
	} {
		if got := firstWord(tc.segment); got != tc.want {
			t.Errorf("firstWord(%q) = %q, want %q", tc.segment, got, tc.want)
		}
	}
}
