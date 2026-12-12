package denyrules

import (
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Commands holds executable positions for declared command rules only.
// Path rules still inspect every original and normalized spelling.
type Commands struct {
	calls    []string
	fallback []string
}

// Match returns the call and the text matched by the first hit. A separator
// inside an argument cannot start another call. The parser visits actual
// nested commands separately, even inside double quotes.
func (c *Commands) Match(rule *regexp.Regexp) (call, match string) {
	for _, line := range c.calls {
		if loc := rule.FindStringIndex(line); loc != nil && loc[0] == 0 {
			return line, line[:loc[1]]
		}
	}
	for _, line := range c.fallback {
		if found := rule.FindString(line); found != "" {
			return line, found
		}
	}
	return "", ""
}

// ShellCommands reads shell grammar without evaluating any expansions.
func ShellCommands(line string) *Commands {
	var c Commands
	c.parse(line, 0)
	return &c
}

// ArgvCommands preserves the broker's argument boundaries. Only scripts
// handed to a shell need parsing.
func ArgvCommands(argv []string) *Commands {
	var c Commands
	c.add(argv, 0)
	return &c
}

// IsShell shares the broker's existing shell vocabulary with the hook.
func IsShell(name string) bool {
	switch name {
	case "sh", "bash", "dash", "ash", "zsh", "ksh":
		return true
	}
	return false
}

var wrapperPrefix = regexp.MustCompile(`^` + commandPrefixes + `$`)

func (c *Commands) add(argv []string, depth int) {
	if len(argv) == 0 {
		return
	}
	line := strings.Join(argv, " ")
	c.calls = append(c.calls, line)
	if cleaned := NormalizePaths(line); cleaned != line {
		c.calls = append(c.calls, cleaned)
	}
	offset := 0
	for i, arg := range argv {
		if IsShell(filepath.Base(arg)) && wrapperPrefix.MatchString(line[:offset]) {
			c.shellArgs(argv[i+1:], depth)
			return
		}
		offset += len(arg) + 1
	}
}

func (c *Commands) shellArgs(args []string, depth int) {
	for i, arg := range args {
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			return
		}
		if strings.HasPrefix(arg, "--") || strings.ContainsAny(arg, "oO") {
			// An option may consume the next word. Preserve the previous
			// scan when the script's position is uncertain.
			c.fallback = append(c.fallback, args[i:]...)
			return
		}
		if strings.Contains(arg, "c") && i+1 < len(args) {
			c.parse(args[i+1], depth+1)
			return
		}
	}
}

func (c *Commands) parse(line string, depth int) {
	// Bound repeated parsing of nested shell strings. Unreadable input
	// retains the original conservative matching behavior.
	if depth > 8 {
		c.fallback = append(c.fallback, Segments(line)...)
		return
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(line), "")
	if err != nil {
		c.fallback = append(c.fallback, Segments(line)...)
		return
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			argv := make([]string, 0, len(n.Args))
			for _, word := range n.Args {
				argv = append(argv, wordText(line, word.Parts))
			}
			c.add(argv, depth)
		case *syntax.Redirect:
			if n.Hdoc != nil {
				// Quoting the delimiter says nothing about whether the
				// recipient interprets stdin. Retain the existing scan.
				body := line[n.Hdoc.Pos().Offset():n.Hdoc.End().Offset()]
				c.fallback = append(c.fallback, Segments(body)...)
			}
		}
		return true
	})
}

func wordText(line string, parts []syntax.WordPart) string {
	var word strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			word.WriteString(p.Value)
		case *syntax.SglQuoted:
			word.WriteString(p.Value)
		case *syntax.DblQuoted:
			word.WriteString(wordText(line, p.Parts))
		default:
			word.WriteString(line[part.Pos().Offset():part.End().Offset()])
		}
	}
	return word.String()
}
