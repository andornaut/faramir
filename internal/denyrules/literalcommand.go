package denyrules

import (
	"regexp"
	"strings"
)

var (
	literalSearch = regexp.MustCompile(`\A[ \t]*(?:rg|grep)(?:[ \t]+-[Finr]+)*[ \t]+(?:--[ \t]+)?'[^'\r\n]*'(?:[ \t]+[a-zA-Z0-9_./][a-zA-Z0-9_./-]*)*[ \t]*\z`)
	patchHereDoc  = regexp.MustCompile(`\A[ \t]*apply_patch[ \t]*<<[ \t]*'([a-zA-Z_][a-zA-Z_0-9]*)'[ \t]*\z`)
)

// LiteralCommand returns the command line to match at its start when the
// complete shell input is a search with a literal needle or a patch with a
// quoted heredoc. Other shapes still use the conservative command matcher.
// Path and operator rules must continue to examine the original input.
func LiteralCommand(line string) (string, bool) {
	line = strings.Trim(line, "\n")
	if literalSearch.MatchString(line) {
		head, needle, _ := strings.Cut(line, "'")
		if !strings.HasPrefix(needle, "-") || strings.HasSuffix(strings.TrimSpace(head), "--") {
			return strings.TrimSpace(line), true
		}
	}
	head, body, ok := strings.Cut(line, "\n")
	if !ok {
		return "", false
	}
	match := patchHereDoc.FindStringSubmatch(head)
	if match == nil {
		return "", false
	}
	for part, rest, more := strings.Cut(body, "\n"); ; part, rest, more = strings.Cut(rest, "\n") {
		if part == match[1] {
			return strings.TrimSpace(head), strings.Trim(rest, " \t\n") == ""
		}
		if !more {
			break
		}
	}
	return "", false
}

// LiteralSearchArgv identifies the same search passed as literal broker argv.
// Quoting the needle lets the shell and argv forms share the option contract.
func LiteralSearchArgv(argv []string) bool {
	if len(argv) < 2 || argv[0] != "rg" && argv[0] != "grep" {
		return false
	}
	for i, arg := range argv[1:] {
		if strings.HasPrefix(arg, "-") && (i == 0 || argv[i] != "--") {
			continue
		}
		if strings.ContainsAny(arg, "'\r\n") {
			return false
		}
		words := append([]string(nil), argv...)
		words[i+1] = "'" + arg + "'"
		for j, word := range argv {
			if j != i+1 && (word == "" || strings.ContainsAny(word, " \t\r\n")) {
				return false
			}
		}
		return literalSearch.MatchString(strings.Join(words, " "))
	}
	return false
}

// CommandAtStart tests the executable position in a known single command.
func CommandAtStart(rule *regexp.Regexp, line string) bool {
	match := rule.FindStringIndex(line)
	return match != nil && match[0] == 0
}
