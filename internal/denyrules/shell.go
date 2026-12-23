package denyrules

import (
	"path/filepath"
	"regexp"
	"slices"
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
	// budget is the bytes of derived text still allowed. Nesting repeats the
	// inner text once per level, which is quadratic without a bound.
	budget   int
	exceeded bool
	// switched counts the su and runuser calls being read into. A call inside
	// one runs as another account, as a call behind sudo does.
	switched int
}

// The derived text allowed per input: a fixed part, and a part that grows with
// the input so the work stays linear in it.
const (
	budgetBase    = 64 << 10
	budgetPerByte = 16
)

type commandCall struct {
	original string
	masked   string
}

// Exceeded reports that the input was not read to its end. Nothing is known
// about the rest, so the caller refuses.
func (c *Commands) Exceeded() bool {
	return c.exceeded
}

func (c *Commands) spend(n int) bool {
	if c.exceeded {
		return false
	}
	c.budget -= n
	c.exceeded = c.budget < 0
	return !c.exceeded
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
	c := Commands{budget: budgetBase + budgetPerByte*len(line)}
	c.parse(line, 0)
	return &c
}

// ArgvCommands preserves the broker's argument boundaries. Only scripts
// handed to a shell need parsing.
func ArgvCommands(argv []string) *Commands {
	size := len(argv)
	for _, arg := range argv {
		size += len(arg)
	}
	c := Commands{budget: budgetBase + budgetPerByte*size}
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

func (c *Commands) add(argv []string, depth int) {
	if len(argv) == 0 {
		return
	}
	shown := showEmpty(argv)
	line := strings.Join(shown, " ")
	if !c.spend(len(line)) {
		return
	}
	masked := maskArgumentSpaces(shown, line)
	c.calls = append(c.calls, commandCall{original: line, masked: masked})
	var cleanedArgs []string
	for i, arg := range shown {
		if cleaned := NormalizePaths(arg); cleaned != arg {
			if cleanedArgs == nil {
				cleanedArgs = append([]string(nil), shown...)
			}
			cleanedArgs[i] = cleaned
		}
	}
	if cleanedArgs != nil {
		cleaned := strings.Join(cleanedArgs, " ")
		c.calls = append(c.calls, commandCall{original: cleaned, masked: maskArgumentSpaces(cleanedArgs, cleaned)})
	}
	if c.switched > 0 && c.spend(len(line)) {
		// Held a second time in sudo's spelling, so the rules written for a
		// command under sudo answer for one under su. The two prefixes are the
		// same length, which keeps the matched text aligned with what is shown.
		c.calls = append(c.calls, commandCall{original: shownSwitch + line, masked: asSudo + masked})
	}
	c.handOn(argv, depth)
}

// showEmpty writes an empty word as a pair of quotes, so it still stands
// between its neighbours once the words are joined: the empty value of a flag
// is a value.
func showEmpty(argv []string) []string {
	if !slices.Contains(argv, "") {
		return argv
	}
	shown := slices.Clone(argv)
	for i, word := range shown {
		if word == "" {
			shown[i] = "''"
		}
	}
	return shown
}

// handOn reads the commands a call runs in turn: a script given to a shell or
// to eval, the arguments of a sourced file, what a find runs, and the command
// behind a runner.
func (c *Commands) handOn(argv []string, depth int) {
	switch name := filepath.Base(argv[0]); {
	case IsShell(name):
		c.shellArgs(argv[1:], depth)
	case name == "eval":
		c.parse(strings.Join(argv[1:], " "), depth+1)
	case name == "source" || name == ".":
		// The guard's own rewrite is `source <wrapper> [flag] '<command>'`, which
		// evals its argument. Any sourced file may do the same, so each argument
		// is read as a script.
		for _, arg := range argv[min(2, len(argv)):] {
			if !strings.HasPrefix(arg, "-") {
				c.parse(arg, depth+1)
			}
		}
	case name == "find":
		c.findExec(argv[1:], depth)
	default:
		if switchesUser(name) {
			c.switched++
			defer func() { c.switched-- }()
		}
		commands, scripts := runnerHandsOn(argv)
		for _, script := range scripts {
			c.parse(script, depth+1)
		}
		for _, i := range commands {
			// Several runners take the command as one string: `watch`, `tmux
			// send-keys`.
			if hasSpace(argv[i]) {
				c.parse(typed(name, argv[i]), depth+1)
			}
			c.add(argv[i:], depth)
		}
	}
}

// A call su or runuser runs, as it is shown in a refusal and as the rules read
// it.
const (
	shownSwitch = "su -c "
	asSudo      = "sudo  "
)

func switchesUser(name string) bool {
	return name == "su" || name == "runuser"
}

// typed is a command string as the runner delivers it. screen's `stuff` types
// its text into a window and reads `\n` as the Enter that runs it.
func typed(runner, text string) string {
	if runner != "screen" {
		return text
	}
	return strings.NewReplacer(`\n`, "\n", `\r`, "\n").Replace(text)
}

func hasSpace(word string) bool {
	return strings.ContainsAny(word, " \t\n")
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

// How a statement's text reaches a shell.
const (
	// fedStdin: its heredoc is the script, as in `cat <<EOF | sh`, and so are
	// the words echo and printf print.
	fedStdin = iota + 1
	// fedOutput: its output is the script, as in `bash -c "$(...)"`, so its
	// arguments are read as one too.
	fedOutput
)

func (c *Commands) parse(line string, depth int) {
	// Bound repeated parsing of nested shell strings. Unreadable input
	// retains the original conservative matching behavior.
	if depth > 8 {
		c.fallback = append(c.fallback, Segments(line)...)
		return
	}
	if !c.spend(len(line)) {
		return
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(line), "")
	if err != nil {
		c.fallback = append(c.fallback, Segments(line)...)
		return
	}
	w := walk{Commands: c, line: line, depth: depth, fed: map[*syntax.Stmt]int{}}
	syntax.Walk(file, w.visit)
}

// walk reads one parsed script. Walk visits a pipeline before its stages and a
// statement before its command, so fed is set before the node it is read at.
type walk struct {
	*Commands

	line  string
	depth int
	fed   map[*syntax.Stmt]int
}

func (w *walk) visit(node syntax.Node) bool {
	if w.exceeded {
		return false
	}
	switch n := node.(type) {
	case *syntax.BinaryCmd:
		if isPipe(n) && readsScript(w.argv(n.Y.Cmd)) {
			w.feed(n.X, fedStdin)
		}
	case *syntax.Stmt:
		w.statement(n)
	case *syntax.CallExpr:
		// A substitution in the command word runs what it prints.
		if len(n.Args) > 0 && len(n.Args[0].Parts) == 1 {
			if substitution, ok := n.Args[0].Parts[0].(*syntax.CmdSubst); ok {
				w.feedAll(substitution.Stmts, fedOutput)
			}
		}
	}
	return true
}

// statement records the statement's own call, and reads as a script whatever
// text of it a shell reads. Any other heredoc body is kept as a document:
// quoting the delimiter says nothing about whether the reader interprets it.
func (w *walk) statement(stmt *syntax.Stmt) {
	argv := w.argv(stmt.Cmd)
	fed := w.fed[stmt]
	shell := readsScript(argv)
	if shell && switchesUser(filepath.Base(argv[0])) {
		// The heredoc su reads runs as the other account too.
		w.switched++
		defer func() { w.switched-- }()
	}
	for _, redirect := range stmt.Redirs {
		switch {
		case redirect.Hdoc != nil:
			body := w.line[redirect.Hdoc.Pos().Offset():redirect.Hdoc.End().Offset()]
			if shell || fed != 0 {
				w.parse(body, w.depth+1)
			} else {
				w.documents = append(w.documents, Segments(body)...)
			}
		case shell && redirect.Op == syntax.WordHdoc:
			w.parse(wordText(w.line, redirect.Word.Parts, false), w.depth+1)
		case shell && redirect.Op == syntax.RdrIn:
			for _, part := range redirect.Word.Parts {
				if substitution, ok := part.(*syntax.ProcSubst); ok {
					w.feedAll(substitution.Stmts, fedOutput)
				}
			}
		}
	}
	if len(argv) == 0 {
		return
	}
	w.add(argv, w.depth)
	if fed == fedOutput || (fed == fedStdin && printsWords(argv[0])) {
		w.parse(printed(strings.Join(argv[1:], " ")), w.depth+1)
		for _, arg := range argv[1:] {
			if hasSpace(arg) {
				w.parse(printed(arg), w.depth+1)
			}
		}
	}
}

// printsWords reports whether a program prints its own arguments, so that
// piping it into a shell runs them.
func printsWords(name string) bool {
	switch filepath.Base(name) {
	case "echo", "printf":
		return true
	}
	return false
}

// printed is text as printf and `echo -e` print it, where `\n` ends a line.
func printed(text string) string {
	return strings.ReplaceAll(text, `\n`, "\n")
}

// argv is a simple command's words, or nil for any other command.
func (w *walk) argv(cmd syntax.Command) []string {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok || w.exceeded {
		return nil
	}
	argv := make([]string, 0, len(call.Args))
	for _, word := range call.Args {
		text := wordText(w.line, word.Parts, false)
		if !w.spend(len(text)) {
			return nil
		}
		argv = append(argv, text)
	}
	return argv
}

func (w *walk) feedAll(stmts []*syntax.Stmt, how int) {
	for _, stmt := range stmts {
		w.feed(stmt, how)
	}
}

// feed marks every stage of a pipeline: a stage between a heredoc and the
// shell may pass its input on unchanged.
func (w *walk) feed(stmt *syntax.Stmt, how int) {
	w.fed[stmt] = how
	if pipeline, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && isPipe(pipeline) {
		w.feed(pipeline.X, how)
		w.feed(pipeline.Y, how)
	}
}

func isPipe(cmd *syntax.BinaryCmd) bool {
	return cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll
}

// wordText is a word as the program receives it, with quoting and escapes
// removed. An expansion is kept as written.
func wordText(line string, parts []syntax.WordPart, quoted bool) string {
	var word strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			word.WriteString(unescape(p.Value, quoted))
		case *syntax.SglQuoted:
			if p.Dollar {
				word.WriteString(ansiEscapes.Replace(p.Value))
			} else {
				word.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			word.WriteString(wordText(line, p.Parts, true))
		default:
			word.WriteString(line[part.Pos().Offset():part.End().Offset()])
		}
	}
	return word.String()
}

// The escapes of $'...' that change where a command or a word ends.
var ansiEscapes = strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\\`, `\`, `\'`, `'`, `\"`, `"`)

// unescape removes the backslashes a shell removes: before any character
// outside quotes, and before `$`, a backquote, `"` and `\` inside double
// quotes. A backslash and the newline after it are both removed.
func unescape(text string, quoted bool) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			next := text[i+1]
			if next == '\n' {
				i++
				continue
			}
			if !quoted || strings.IndexByte("$`\"\\", next) >= 0 {
				i++
				out.WriteByte(next)
				continue
			}
		}
		out.WriteByte(text[i])
	}
	return out.String()
}
