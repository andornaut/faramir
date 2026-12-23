package denyrules

import (
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Commands holds executable positions for declared command rules and operator
// rules. Path rules still inspect every original and normalized spelling.
type Commands struct {
	calls    []commandCall
	fallback []string
	// documents are heredoc bodies whose reader is not a shell. Whether they
	// are run cannot be told, so only Match reads them.
	documents []string
}

type commandCall struct {
	original string
	masked   string
}

// Match returns the call and the text matched by the first hit. A separator
// inside an argument cannot start another call. The parser visits actual
// nested commands separately, even inside double quotes.
func (c *Commands) Match(rule *regexp.Regexp) (call, match string) {
	if call, match = c.MatchRun(rule); match != "" {
		return call, match
	}
	return findIn(c.documents, rule)
}

// MatchRun is Match without the heredoc bodies no shell is known to read, so
// a document quoting a command is not refused for it.
func (c *Commands) MatchRun(rule *regexp.Regexp) (call, match string) {
	for _, candidate := range c.calls {
		if loc := rule.FindStringIndex(candidate.masked); loc != nil && loc[0] == 0 {
			return candidate.original, candidate.original[:loc[1]]
		}
	}
	return findIn(c.fallback, rule)
}

func findIn(lines []string, rule *regexp.Regexp) (line, match string) {
	for _, line := range lines {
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
	masked := maskArgumentSpaces(argv, line)
	c.calls = append(c.calls, commandCall{original: line, masked: masked})
	var cleanedArgs []string
	for i, arg := range argv {
		if cleaned := NormalizePaths(arg); cleaned != arg {
			if cleanedArgs == nil {
				cleanedArgs = append([]string(nil), argv...)
			}
			cleanedArgs[i] = cleaned
		}
	}
	if cleanedArgs != nil {
		cleaned := strings.Join(cleanedArgs, " ")
		c.calls = append(c.calls, commandCall{original: cleaned, masked: maskArgumentSpaces(cleanedArgs, cleaned)})
	}
	c.nested(argv, masked, depth)
}

// nested reads the commands a call hands on: a script given to a shell or to
// eval, the arguments of a sourced file, and what a find runs.
//
// A flag may take the next word as its argument, so the word a call runs is
// not known exactly: every word the prefixes could end before is tried, and
// the first that hands something on is taken.
func (c *Commands) nested(argv []string, masked string, depth int) {
	for _, i := range commandWords(argv, masked) {
		switch name := filepath.Base(argv[i]); {
		case IsShell(name):
			c.shellArgs(argv[i+1:], depth)
		case name == "eval":
			c.parse(strings.Join(argv[i+1:], " "), depth+1)
		case name == "source" || name == ".":
			// The guard's own rewrite is `source <wrapper> [flag] '<command>'`,
			// which evals its argument. Any sourced file may do the same, so
			// each argument is read as a script.
			for _, arg := range argv[min(i+2, len(argv)):] {
				if !strings.HasPrefix(arg, "-") {
					c.parse(arg, depth+1)
				}
			}
		case name == "find":
			c.findExec(argv[i+1:], depth)
		default:
			continue
		}
		return
	}
}

// commandWords are the indexes a call's own command could sit at: every word
// that only prefixes running something else come before.
func commandWords(argv []string, masked string) []int {
	var out []int
	offset := 0
	for i, arg := range argv {
		if wrapperPrefix.MatchString(masked[:offset]) {
			out = append(out, i)
		}
		offset += len(arg) + 1
	}
	return out
}

// findExec reads the command each -exec of a find runs.
func (c *Commands) findExec(args []string, depth int) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-exec", "-execdir", "-ok", "-okdir":
			end := i + 1
			for end < len(args) && args[end] != ";" && args[end] != "+" {
				end++
			}
			c.add(args[i+1:end], depth)
			i = end
		}
	}
}

// Preserve token boundaries for the command regex without changing byte offsets
// in diagnostics. Whitespace inside one argument cannot separate command words
// or wrapper options. NUL is not shell whitespace and cannot occur in exec argv.
func maskArgumentSpaces(argv []string, line string) string {
	var masked []byte
	offset := 0
	for _, arg := range argv {
		for i := range len(arg) {
			switch arg[i] {
			case ' ', '\t', '\n', '\r', '\f':
				if masked == nil {
					masked = []byte(line)
				}
				masked[offset+i] = 0
			}
		}
		offset += len(arg) + 1
	}
	if masked == nil {
		return line
	}
	return string(masked)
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
	// Statements whose output a shell reads as its script. Walk visits a
	// pipeline before its stages, so each is known before it is reached.
	piped := map[*syntax.Stmt]bool{}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			c.add(callArgv(line, n), depth)
		case *syntax.BinaryCmd:
			if isPipe(n) && runsShell(line, n.Y.Cmd) {
				markStages(n.X, piped)
			}
		case *syntax.Stmt:
			c.stdinText(line, n, piped[n] || runsShell(line, n.Cmd), depth)
		}
		return true
	})
}

func callArgv(line string, call *syntax.CallExpr) []string {
	argv := make([]string, 0, len(call.Args))
	for _, word := range call.Args {
		argv = append(argv, wordText(line, word.Parts))
	}
	return argv
}

func isPipe(cmd *syntax.BinaryCmd) bool {
	return cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll
}

// runsShell reports whether a command is a call to a shell, behind any prefix.
func runsShell(line string, cmd syntax.Command) bool {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	argv := callArgv(line, call)
	for _, i := range commandWords(argv, maskArgumentSpaces(argv, strings.Join(argv, " "))) {
		if IsShell(filepath.Base(argv[i])) {
			return true
		}
	}
	return false
}

// markStages records every stage of a pipeline: a stage between a heredoc and
// the shell may pass its input on unchanged.
func markStages(stmt *syntax.Stmt, piped map[*syntax.Stmt]bool) {
	piped[stmt] = true
	if pipeline, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && isPipe(pipeline) {
		markStages(pipeline.X, piped)
		markStages(pipeline.Y, piped)
	}
}

// stdinText reads a statement's heredoc or here-string as a script where a
// shell reads it. Any other heredoc body is kept as a document: quoting the
// delimiter says nothing about whether the reader interprets it.
func (c *Commands) stdinText(line string, stmt *syntax.Stmt, toShell bool, depth int) {
	for _, redirect := range stmt.Redirs {
		switch {
		case redirect.Hdoc != nil:
			body := line[redirect.Hdoc.Pos().Offset():redirect.Hdoc.End().Offset()]
			if toShell {
				c.parse(body, depth+1)
			} else {
				c.documents = append(c.documents, Segments(body)...)
			}
		case redirect.Op == syntax.WordHdoc && toShell:
			c.parse(wordText(line, redirect.Word.Parts), depth+1)
		}
	}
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
