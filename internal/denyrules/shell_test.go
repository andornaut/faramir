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
