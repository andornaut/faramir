package denyrules

import "testing"

// A command handed on by eval, a sourced file, find or a shell's standard input
// is at a command position like any other.
func TestNestedCommandsAreRead(t *testing.T) {
	rule, err := Compile(CommandRule("agentctl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		line string
		deny bool
	}{
		{"eval 'agentctl get'", true},
		{`eval "ls; agentctl get"`, true},
		{"find . -name x -exec agentctl get {} \\;", true},
		{"find . -execdir sh -c 'agentctl get' \\; -print", true},
		{"source ./wrap.sh 'ls; agentctl get'", true},
		{". ./wrap.sh --stream 'agentctl get'", true},
		{"bash <<'EOF'\nls\nagentctl get\nEOF", true},
		{"sudo sh <<< 'agentctl get'", true},
		{"cat <<'EOF' | bash\nagentctl get\nEOF", true},
		{"cat <<'EOF' | sort | env A=1 sh\nagentctl get\nEOF", true},

		{"echo eval 'agentctl get'", false},
		{"find . -name 'agentctl get'", false},
		{"source ./agentctl", false},
		{"wc -l <<< 'agentctl get'", false},
		{"cat <<< 'agentctl get' | grep sh", false},

		// Words echo and printf print are the script of the shell they are piped
		// into, for a declared command as for an operator one.
		{"echo 'agentctl get' | sh", true},
		{"echo agentctl get | sudo sh", true},
		{`printf 'ls\nagentctl get\n' | bash -s`, true},
		{"echo 'agentctl get' | tee log | sh", true},
		{"echo 'agentctl get'", false},
		{"echo 'agentctl get' | tee log", false},
		{`printf 'agentctl get\n' | wc -l`, false},
	} {
		if _, match := ShellCommands(tc.line).Match(rule); (match != "") != tc.deny {
			t.Errorf("deny = %v, want %v: %q", match != "", tc.deny, tc.line)
		}
	}
}

// A heredoc no shell is known to read may still be run by its reader, so Match
// reads it. MatchRun is for a rule that must not refuse a document.
func TestAHeredocNoShellReadsIsADocument(t *testing.T) {
	rule, err := Compile(CommandRule("agentctl"))
	if err != nil {
		t.Fatal(err)
	}
	commands := ShellCommands("cat > notes.md <<'EOF'\nagentctl get\nEOF")
	if _, match := commands.Match(rule); match == "" {
		t.Error("Match skipped a heredoc body")
	}
	if _, match := commands.MatchRun(rule); match != "" {
		t.Error("MatchRun read a document as a command")
	}
}
