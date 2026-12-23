package denyrules

import (
	"strings"
	"testing"
)

// The flags of sudo that take no value, as sudo(8) lists them. The ones that
// take one come from the runners table.
const sudoBareFlags = "ABbEeHiKklNnPSsVv"

var sudoBareLongFlags = []string{
	"askpass", "bell", "background", "preserve-env", "preserve-env=HOME", "edit",
	"set-home", "help", "login", "remove-timestamp", "reset-timestamp", "list",
	"non-interactive", "no-update", "preserve-groups", "stdin", "shell",
	"version", "validate",
}

// No flag of sudo, in any spelling, hides the command behind it: the rule for
// faramir under sudo and the runner scan both reach it.
func TestEverySudoFlagLeavesItsCommandRefused(t *testing.T) {
	underSudo, err := Compile(fallbackOperator[0].Pattern)
	if err != nil {
		t.Fatal(err)
	}
	declared, err := Compile(CommandRule("agentctl"))
	if err != nil {
		t.Fatal(err)
	}
	sudo := runners["sudo"]
	flags := make([][]string, 0, len(sudoBareFlags)+len(sudoBareLongFlags)+5*len(sudo.argFlags)+4*len(sudo.longArgs))
	for _, flag := range sudoBareFlags {
		flags = append(flags, []string{"-" + string(flag)})
	}
	for _, flag := range sudoBareLongFlags {
		flags = append(flags, []string{"--" + flag})
	}
	for _, flag := range sudo.argFlags {
		short := "-" + string(flag)
		flags = append(flags,
			[]string{short, "value"},
			[]string{short + "value"},
			[]string{short, ""},
			[]string{"-n" + string(flag), "value"},
			[]string{"-n" + string(flag) + "value"},
		)
	}
	for _, flag := range sudo.longArgs {
		flags = append(flags,
			[]string{"--" + flag, "value"},
			[]string{"--" + flag + "=value"},
			[]string{"--" + flag + "="},
			[]string{"--" + flag, ""},
		)
	}
	for _, flag := range flags {
		for _, end := range [][]string{nil, {"--"}} {
			prefix := append(append([]string{"sudo"}, flag...), end...)
			for _, tc := range []struct {
				rule    string
				command []string
			}{
				{"faramir under sudo", []string{"faramir", "status"}},
				{"a declared command", []string{"agentctl", "get"}},
			} {
				argv := append(append([]string{}, prefix...), tc.command...)
				rule := underSudo
				if tc.command[0] == "agentctl" {
					rule = declared
				}
				if _, match := ArgvCommands(argv).MatchRun(rule); match == "" {
					t.Errorf("%s was not refused as an argv: %q", tc.rule, argv)
				}
				line := shellLine(argv)
				if _, match := ShellCommands(line).MatchRun(rule); match == "" {
					t.Errorf("%s was not refused as a line: %s", tc.rule, line)
				}
			}
		}
	}
}

// shellLine spells an argv as a shell line, quoting the words that need it.
func shellLine(argv []string) string {
	words := make([]string, len(argv))
	for i, word := range argv {
		words[i] = word
		if word == "" {
			words[i] = "''"
		}
	}
	return strings.Join(words, " ")
}
