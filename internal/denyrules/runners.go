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
	// scriptFlags are the short flags whose next word is a command string.
	scriptFlags string
	// subcommands, where set, are the only first words after which the runner
	// runs anything. Any other subcommand takes text.
	subcommands []string
}

// scriptLongFlags are the long flags whose value is a command string, with "="
// or as the next word.
var scriptLongFlags = []string{"command", "session-command", "split-string"}

var runners = map[string]runner{
	"sudo": {argFlags: "CDghpRrTtUu", longArgs: []string{
		"close-from", "chdir", "group", "host", "prompt", "chroot", "role",
		"command-timeout", "type", "other-user", "user",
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
	"runuser":     {argFlags: "ugGsw", operands: 1, scriptFlags: "c"},
	"pkexec":      {longArgs: []string{"user"}},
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
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// runnerCommands is the indexes at which a runner's command may start: the
// first word that is neither a flag, a flag's argument nor an assignment, and
// one more for each operand the runner takes.
func runnerCommands(argv []string) []int {
	commands, _ := runnerHandsOn(argv)
	return commands
}

// runnerHandsOn is runnerCommands and the command strings the runner's flags
// carry.
func runnerHandsOn(argv []string) (commands []int, scripts []string) {
	r, ok := runners[filepath.Base(argv[0])]
	if !ok {
		return nil, nil
	}
	skip := r.operands
	if r.subcommands != nil {
		skip = 1
	}
	for i := 1; i < len(argv); i++ {
		switch word := argv[i]; {
		case word == "--":
			if i+1 < len(argv) && r.subcommands == nil {
				commands = append(commands, i+1)
			}
			return commands, scripts
		case strings.HasPrefix(word, "--"):
			name, value, attached := strings.Cut(word[2:], "=")
			switch {
			case slices.Contains(scriptLongFlags, name) && attached:
				scripts = append(scripts, value)
			case slices.Contains(scriptLongFlags, name) && i+1 < len(argv):
				i++
				scripts = append(scripts, argv[i])
			case slices.Contains(r.longArgs, name) && !attached:
				i++
			}
		case strings.HasPrefix(word, "-") && len(word) > 1:
			last := word[len(word)-1]
			switch {
			case strings.IndexByte(r.scriptFlags, last) >= 0 && i+1 < len(argv):
				i++
				scripts = append(scripts, argv[i])
			case strings.IndexByte(r.argFlags, last) >= 0:
				i++
			}
		case word == "-" || assignment.MatchString(word):
		default:
			if r.subcommands != nil && len(commands) == 0 && skip == 1 {
				if !slices.Contains(r.subcommands, word) {
					return nil, scripts
				}
				skip = 0
				continue
			}
			commands = append(commands, i)
			if len(commands) > skip {
				return commands, scripts
			}
		}
	}
	return commands, scripts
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
		return true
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
