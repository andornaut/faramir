package denyrules

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// runner is a program that runs the command in its arguments. Its flags are
// named so the scan knows which words belong to the runner: a guess here either
// misses the command or reads an argument of it as one.
type runner struct {
	// argFlags are the short flags that take the next word.
	argFlags string
	// longArgs are the long flags that take the next word when written
	// without "=".
	longArgs []string
	// operands is how many words that are not flags may precede the command:
	// the duration of timeout.
	operands int
	// operandFlags are the short flags that give the operand instead: after
	// `runuser -u NAME` the next word is the command.
	operandFlags string
	// scriptFlags are the short flags whose next word is a command string.
	scriptFlags string
	// subcommands, where set, are the only first words after which the runner
	// runs anything. Any other subcommand takes text.
	subcommands []string
}

// userFlag is the long flag that names the account to run as.
const userFlag = "user"

// scriptLongFlags are the long flags whose value is a command string, with "="
// or as the next word.
var scriptLongFlags = []string{"command", "session-command", "split-string"}

var runners = map[string]runner{
	"sudo": {argFlags: "CDghpRrTtUu", longArgs: []string{
		"close-from", "chdir", "group", "host", "prompt", "chroot", "role",
		"command-timeout", "type", "other-user", userFlag,
	}},
	"doas":    {argFlags: "Cu"},
	"nohup":   {},
	"time":    {argFlags: "fo"},
	"command": {},
	"builtin": {},
	"exec":    {argFlags: "a"},
	"xargs":   {argFlags: "adEILnPs"},
	"stdbuf":  {argFlags: "ioe"},
	"nice":    {argFlags: "n"},
	"ionice":  {argFlags: "cnpPu"},
	"setsid":  {},
	"chronic": {},
	"timeout": {argFlags: "ks", operands: 1},
	"env":     {argFlags: "uC", scriptFlags: "S"},
	"watch":   {argFlags: "n"},
	"script":  {argFlags: "IOBTmEo", operands: 1, scriptFlags: "c"},
	"tmux": {argFlags: "tscnFxyeLSf", subcommands: []string{
		"send-keys", "send", "new-session", "new", "new-window", "neww",
		"split-window", "splitw", "run-shell", "run", "respawn-pane", "respawnp",
		"respawn-window", "respawnw", "display-popup", "popup", "if-shell", "if",
		"pipe-pane", "pipep",
	}},
	"screen":      {argFlags: "SXceLpstT"},
	"su":          {argFlags: "gGsw", operands: 1, scriptFlags: "c"},
	"runuser":     {argFlags: "ugGsw", operands: 1, operandFlags: "u", scriptFlags: "c"},
	"pkexec":      {longArgs: []string{userFlag}},
	"systemd-run": {argFlags: "pMHuE", longArgs: []string{"unit", "uid", "gid", "property", "setenv", "working-directory", "slice", "description"}},
	"setpriv": {longArgs: []string{
		"reuid", "ruid", "euid", "regid", "rgid", "egid", "groups", "inh-caps",
		"ambient-caps", "bounding-set", "securebits", "pdeathsig",
		"selinux-label", "apparmor-profile",
	}},
	"strace":   {argFlags: "eopsaPuEIbXSU"},
	"flock":    {argFlags: "wE", operands: 1, scriptFlags: "c"},
	"parallel": {argFlags: "jS"},
	"trap":     {},
	// `faramir redact -- COMMAND` runs the command itself. The command of
	// `faramir run` goes to the broker, which checks it there.
	"faramir": {subcommands: []string{"redact"}},
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// runnerCommands is the indexes at which a runner's command may start: the
// first word that is neither a flag, a flag's argument nor an assignment, and
// one more for each operand the runner takes.
func runnerCommands(argv []string) []int {
	commands, _ := runnerHandsOn(argv)
	return commands
}

// isScriptFlag reports whether a word is a short flag ending in one that takes
// a command string.
func isScriptFlag(r runner, word string) bool {
	return len(word) > 1 && word[0] == '-' && word[1] != '-' &&
		strings.IndexByte(r.scriptFlags, word[len(word)-1]) >= 0
}

// runnerHandsOn is runnerCommands and the command strings the runner's flags
// carry.
func runnerHandsOn(argv []string) (commands []int, scripts []string) {
	r, ok := runners[filepath.Base(argv[0])]
	if !ok {
		return nil, nil
	}
	scan := handOff{runner: r, argv: argv, skip: r.operands}
	if r.subcommands != nil {
		scan.skip = 1
	}
	ended := false
	for scan.at = 1; scan.at < len(argv) && !scan.done; scan.at++ {
		switch word := argv[scan.at]; {
		case word == "--" && !ended:
			// The flags end here. What follows is the operands and the
			// command, and for su the flags its shell is given.
			ended = true
		case ended && !isScriptFlag(r, word):
			scan.command()
		case strings.HasPrefix(word, "--"):
			scan.longFlag(word[2:])
		case strings.HasPrefix(word, "-") && len(word) > 1:
			scan.shortFlags(word)
		case word == "-" || assignment.MatchString(word):
		case r.subcommands != nil && scan.skip == 1:
			// Only some subcommands run anything, and the name is no command.
			scan.skip = 0
			scan.done = !slices.Contains(r.subcommands, word)
		default:
			scan.command()
		}
	}
	return scan.commands, scan.scripts
}

// handOff is one scan of a runner's words.
type handOff struct {
	runner

	argv []string
	// at is the word being read. A flag that takes the next word moves it on.
	at int
	// skip is how many more operands may precede the command.
	skip     int
	done     bool
	commands []int
	scripts  []string
}

// command records the word as a place the command may start, and ends the
// scan once no operand can precede it.
func (h *handOff) command() {
	h.commands = append(h.commands, h.at)
	h.done = len(h.commands) > h.skip
}

// next is the word after the one being read, which a flag takes as its value.
func (h *handOff) next() string {
	if h.at+1 >= len(h.argv) {
		return ""
	}
	h.at++
	return h.argv[h.at]
}

func (h *handOff) longFlag(flag string) {
	name, value, attached := strings.Cut(flag, "=")
	switch {
	case slices.Contains(scriptLongFlags, name):
		if !attached {
			value = h.next()
		}
		h.scripts = append(h.scripts, value)
	case slices.Contains(h.longArgs, name) && !attached:
		h.next()
	case name == userFlag && h.operandFlags != "":
		h.skip = 0
	}
}

// shortFlags reads a cluster. Its first letter that takes a value takes the
// rest of the word, or the next word where nothing is left.
func (h *handOff) shortFlags(word string) {
	at := strings.IndexAny(word[1:], h.scriptFlags+h.argFlags) + 1
	if at == 0 {
		return
	}
	value := word[at+1:]
	if value == "" {
		value = h.next()
	}
	switch {
	case strings.IndexByte(h.scriptFlags, word[at]) >= 0:
		h.scripts = append(h.scripts, value)
	case strings.IndexByte(h.operandFlags, word[at]) >= 0:
		h.skip = 0
	}
}

// readsScript reports whether a call starts a shell that reads its standard
// input: a shell by name, behind any runner, or the shell that `sudo -s`, `sudo
// -i` and su start.
func readsScript(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	name := filepath.Base(argv[0])
	if IsShell(name) {
		return !slices.ContainsFunc(argv[1:], readsOnly)
	}
	commands := runnerCommands(argv)
	switch name {
	case "sudo", "doas":
		if len(commands) == 0 && slices.ContainsFunc(argv[1:], startsShell) {
			return true
		}
	case "su", "runuser":
		if !slices.ContainsFunc(argv[1:], takesCommand) {
			return true
		}
	}
	for _, i := range commands {
		if readsScript(argv[i:]) {
			return true
		}
	}
	return false
}

// readsOnly is the -n of a shell, which parses its input and runs none of it.
func readsOnly(flag string) bool {
	return strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.Contains(flag, "n")
}

func startsShell(flag string) bool {
	if flag == "--shell" || flag == "--login" {
		return true
	}
	return strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.ContainsAny(flag, "si")
}

func takesCommand(flag string) bool {
	if flag == "--command" || flag == "--session-command" || strings.HasPrefix(flag, "--command=") {
		return true
	}
	return strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.HasSuffix(flag, "c")
}
