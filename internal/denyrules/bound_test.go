package denyrules

import (
	"strings"
	"testing"
)

// The text derived from an input is bounded by a multiple of its length, so
// reading and matching stay linear in it. Nesting repeats the inner text at
// every level, which is what the bound stops.
func TestDerivedTextIsBoundedByTheInput(t *testing.T) {
	for _, tc := range []struct {
		name     string
		line     string
		exceeded bool
	}{
		{"nested substitutions", strings.Repeat("echo $(", 4000) + "true" + strings.Repeat(")", 4000), true},
		{"a chain of runners", strings.Repeat("sudo -n ", 4000) + "true", true},
		{"flag pairs", "sudo" + strings.Repeat(" -a b", 4000) + " true", false},
		{"a long list", strings.Repeat("ls -l /srv; ", 4000), false},
		{"shallow nesting", strings.Repeat("echo $(", 20) + "true" + strings.Repeat(")", 20), false},
	} {
		commands := ShellCommands(tc.line)
		if commands.Exceeded() != tc.exceeded {
			t.Errorf("%s: Exceeded = %v, want %v", tc.name, commands.Exceeded(), tc.exceeded)
		}
		derived := 0
		for _, call := range commands.calls {
			derived += len(call.masked)
		}
		// Each call may be held twice, once with its paths cleaned.
		if limit := 2 * (budgetBase + budgetPerByte*len(tc.line)); derived > limit {
			t.Errorf("%s: %d bytes derived from %d, over the limit of %d", tc.name, derived, len(tc.line), limit)
		}
	}
}

func TestAnArgvIsBoundedTheSameWay(t *testing.T) {
	argv := strings.Fields(strings.Repeat("sudo -n ", 4000) + "true")
	if !ArgvCommands(argv).Exceeded() {
		t.Error("a chain of 4000 runners was read to its end")
	}
	if ArgvCommands([]string{"sudo", "-n", "true"}).Exceeded() {
		t.Error("an ordinary argv exceeded the bound")
	}
}
