package denyrules

import (
	"strings"
	"testing"
)

func TestDeclaredCommandsKeepLiteralWrapperArgumentsTogether(t *testing.T) {
	rule, err := Compile(CommandRule("mrs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		shell string
		argv  []string
		deny  bool
	}{
		{
			name:  "assignment value is data",
			shell: "env NOTE='value sh -c mrs' printf ready",
			argv:  []string{"env", "NOTE=value sh -c mrs", "printf", "ready"},
		},
		{
			name:  "option value is data",
			shell: "sudo -u 'person sh -c mrs' printf ready",
			argv:  []string{"sudo", "-u", "person sh -c mrs", "printf", "ready"},
		},
		{
			name:  "direct execution after assignment value",
			shell: "env NOTE='value words' mrs",
			argv:  []string{"env", "NOTE=value words", "mrs"},
			deny:  true,
		},
		{
			name:  "shell after assignment value",
			shell: "env NOTE='value words' sh -c 'printf ready; mrs'",
			argv:  []string{"env", "NOTE=value words", "sh", "-c", "printf ready; mrs"},
			deny:  true,
		},
		{
			name:  "shell after option value",
			shell: "sudo -u 'person name' sh -c 'printf ready; mrs'",
			argv:  []string{"sudo", "-u", "person name", "sh", "-c", "printf ready; mrs"},
			deny:  true,
		},
		{
			name:  "nested wrappers preserve data",
			shell: "sudo -u 'person name' env NOTE='value sh -c mrs' printf ready",
			argv:  []string{"sudo", "-u", "person name", "env", "NOTE=value sh -c mrs", "printf", "ready"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, commands := range []*Commands{ShellCommands(tc.shell), ArgvCommands(tc.argv)} {
				call, match := commands.Match(rule)
				if (match != "") != tc.deny {
					t.Errorf("Match = (%q, %q), want deny %v", call, match, tc.deny)
				}
				if strings.ContainsRune(call+match, 0) {
					t.Error("diagnostics contain internal token masking")
				}
			}
		})
	}
}

func TestACommandWordCannotComeFromInsideOneArgument(t *testing.T) {
	rule, err := Compile(CommandRule("agentctl read"))
	if err != nil {
		t.Fatal(err)
	}
	if _, hit := ArgvCommands([]string{"agentctl read"}).Match(rule); hit != "" {
		t.Fatal("one executable token was split into two command words")
	}
	if _, hit := ArgvCommands([]string{"agentctl", "read"}).Match(rule); hit == "" {
		t.Fatal("lost the declared command with separate arguments")
	}
}

// One prefix list serves both tiers, so a prefix reaches a declared command
// through a shell line and through the broker's argv alike.
func TestAPrefixThatRunsACommandReachesItOnBothTiers(t *testing.T) {
	rule, err := Compile(CommandRule("op read"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		line string
		deny bool
	}{
		{"timeout 10 op read x", true},
		{"timeout -k 5 10 op read x", true},
		{"timeout --signal=KILL 10 op read x", true},
		{"env -i op read x", true},
		{"env -u FOO BAR=1 op read x", true},
		{"exec op read x", true},
		{"setsid op read x", true},
		{"sudo op read x", true},
		{"sudo -u me op read x", true},
		{"doas op read x", true},
		{"nohup op read x", true},
		{"time op read x", true},
		{"command op read x", true},
		{"xargs op read x", true},
		{"stdbuf -oL op read x", true},
		{"nice -n 5 op read x", true},
		{"ionice -c 3 op read x", true},
		{"sudo nice op read x", true},
		{"timeout 10 ls", false},
		{"timeout 10 ls op read", false},
		{"env FOO=1 make", false},
		{"env -u op make read", false},
		{"exec ls", false},
	} {
		if call, _ := ShellCommands(tc.line).Match(rule); (call != "") != tc.deny {
			t.Errorf("shell %q: refused = %v, want %v", tc.line, call != "", tc.deny)
		}
		if call, _ := ArgvCommands(strings.Fields(tc.line)).Match(rule); (call != "") != tc.deny {
			t.Errorf("argv %q: refused = %v, want %v", tc.line, call != "", tc.deny)
		}
	}
}
