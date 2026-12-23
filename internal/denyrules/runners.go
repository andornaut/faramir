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
	// the duration of timeout, the subcommand of tmux.
	operands int
}

// A flag left out of argFlags is one whose next word is the command or a
// string of it, such as the -c of su, script and flock.
var runners = map[string]runner{
	"sudo": {argFlags: "CDghpRrTtUu", longArgs: []string{
		"close-from", "chdir", "group", "host", "prompt", "chroot", "role",
		"command-timeout", "type", "other-user", "user",
	}},
	"doas":        {argFlags: "Cu"},
	"nohup":       {},
	"time":        {argFlags: "fo"},
	"command":     {},
	"builtin":     {},
	"exec":        {argFlags: "a"},
	"xargs":       {argFlags: "adEILnPs"},
	"stdbuf":      {argFlags: "ioe"},
	"nice":        {argFlags: "n"},
	"ionice":      {argFlags: "cnpPu"},
	"setsid":      {},
	"chronic":     {},
	"timeout":     {argFlags: "ks", operands: 1},
	"env":         {argFlags: "uC"},
	"watch":       {argFlags: "n"},
	"script":      {argFlags: "IOBTmEo", operands: 1},
	"tmux":        {argFlags: "tscnFxyeLSf", operands: 1},
	"screen":      {argFlags: "SXceLpstT"},
	"su":          {argFlags: "gGsw", operands: 1},
	"runuser":     {argFlags: "ugGsw", operands: 1},
	"pkexec":      {longArgs: []string{"user"}},
	"systemd-run": {argFlags: "pMHuE", longArgs: []string{"unit", "uid", "gid", "property", "setenv", "working-directory", "slice", "description"}},
	"setpriv": {longArgs: []string{
		"reuid", "ruid", "euid", "regid", "rgid", "egid", "groups", "inh-caps",
		"ambient-caps", "bounding-set", "securebits", "pdeathsig",
		"selinux-label", "apparmor-profile",
	}},
	"strace":   {argFlags: "eopsaPuEIbXSU"},
	"flock":    {argFlags: "wE", operands: 1},
	"parallel": {argFlags: "jS"},
	"trap":     {},
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// runnerCommands is the indexes at which a runner's command may start: the
// first word that is neither a flag, a flag's argument nor an assignment, and
// one more for each operand the runner takes.
func runnerCommands(argv []string) []int {
	r, ok := runners[filepath.Base(argv[0])]
	if !ok {
		return nil
	}
	var out []int
	for i := 1; i < len(argv); i++ {
		switch word := argv[i]; {
		case word == "--":
			if i+1 < len(argv) {
				out = append(out, i+1)
			}
			return out
		case strings.HasPrefix(word, "--"):
			if slices.Contains(r.longArgs, word[2:]) {
				i++
			}
		case strings.HasPrefix(word, "-"):
			if len(word) > 1 && strings.IndexByte(r.argFlags, word[len(word)-1]) >= 0 {
				i++
			}
		case assignment.MatchString(word):
		default:
			out = append(out, i)
			if len(out) > r.operands {
				return out
			}
		}
	}
	return out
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
