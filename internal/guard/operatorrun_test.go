package guard

import (
	"strings"
	"testing"
	"time"
)

// An operator command is refused where it would run and nowhere else: quoting
// one in a search, a message or a document is ordinary work.
func TestAnOperatorCommandIsRefusedOnlyWhereItRuns(t *testing.T) {
	for _, tc := range []struct {
		command string
		refused bool
	}{
		{"faramir enrol .", true},
		{"/usr/local/bin/faramir enrol .", true},
		{"./bin/faramir init", true},
		{"sudo faramir status", true},
		{"sudo -n faramir status", true},
		{"sudo -u root /usr/local/bin/faramir init", true},
		{"sudo -u faramir-keeper cat notes", true},
		{"nohup faramir init", true},
		{"time faramir init", true},
		{"command faramir init", true},
		{"nice -n 5 faramir init", true},
		{"timeout 10 faramir init", true},
		{"env FOO=1 faramir init", true},
		{"FOO=1 faramir init", true},
		{"exec faramir init", true},
		{"setsid faramir init", true},
		{"stdbuf -oL faramir init", true},
		{"ionice -c 3 faramir init", true},
		{"doas faramir init", true},
		{"xargs faramir init", true},
		{"ls; faramir init", true},
		{"ls && faramir init", true},
		{"ls || faramir init", true},
		{"ls | faramir init", true},
		{"ls & faramir init", true},
		{"ls\nfaramir init", true},
		{"echo $(faramir init)", true},
		{`echo "$(sudo faramir status)"`, true},
		{"echo `faramir init`", true},
		{"(faramir init)", true},
		{"{ faramir init; }", true},
		{"if true; then faramir init; fi", true},
		{"for f in a b; do faramir init; done", true},
		{"while true; do faramir init; done", true},
		{"sh -c 'faramir init'", true},
		{`bash -lc "ls; faramir init"`, true},
		{"sudo sh -c 'faramir init'", true},
		{"eval 'faramir init'", true},
		{`eval "ls; faramir init"`, true},
		{"find . -exec faramir init \\;", true},
		{"find . -name x -exec sh -c 'faramir init' \\;", true},
		{"bash <<'EOF'\nfaramir init\nEOF", true},
		{"sh <<EOF\nls\nsudo faramir status\nEOF", true},
		{"bash <<< 'faramir init'", true},
		{"cat <<'EOF' | sh\nfaramir init\nEOF", true},
		{"cat <<'EOF' | tee copy | sudo bash\nfaramir init\nEOF", true},
		// Runners that take the command as words or as one string.
		{"watch faramir init", true},
		{"watch -n 1 'sudo faramir status'", true},
		{"script -c 'faramir init' /dev/null", true},
		{"script -q out -c 'faramir init'", true},
		{"tmux send-keys 'faramir init' Enter", true},
		{"tmux send-keys -t work 'faramir init' Enter", true},
		{"tmux new-session -d -s work 'faramir init'", true},
		{"tmux new-window 'faramir init'", true},
		{"tmux split-window 'faramir init'", true},
		{"tmux run-shell 'faramir init'", true},
		{"screen -dm faramir init", true},
		{"screen -dmS work faramir init", true},
		{"su -c 'faramir init'", true},
		{"su root -c 'faramir init'", true},
		{"runuser -u root -- faramir init", true},
		{"runuser -l root -c 'faramir init'", true},
		{"pkexec faramir init", true},
		{"systemd-run --user faramir init", true},
		{"systemd-run -p Nice=5 faramir init", true},
		{"setpriv --reuid 0 faramir init", true},
		{"strace -f faramir init", true},
		{"strace -o out faramir init", true},
		{"flock /tmp/lock faramir init", true},
		{"flock /tmp/lock -c 'faramir init'", true},
		{"chronic faramir init", true},
		{"parallel faramir init ::: a b", true},
		{"builtin eval 'faramir init'", true},
		{"builtin command faramir init", true},
		{"trap 'faramir init' EXIT", true},
		{"env -S 'faramir init'", true},
		// Text echoed or printed into a shell.
		{"echo 'faramir init' | sh", true},
		{"echo faramir init | sudo sh", true},
		{`printf 'faramir init\n' | bash -s`, true},
		{`printf '%s\n' 'faramir init' | sh`, true},
		{"echo 'faramir init' | tee log | bash", true},
		{"/bin/echo 'sudo faramir status' | /bin/sh", true},
		{"su --command='faramir init'", true},
		{"su --command 'faramir init'", true},
		{"env -S 'A=1 faramir init'", true},
		{"env --split-string='faramir init'", true},
		{`screen -S work -X stuff 'faramir init\n'`, true},
		{"sudo \\\n faramir status", true},
		// su and runuser to a service account, as sudo -u is.
		{"sudo su - faramir-exec", true},
		{"su faramir-keeper", true},
		{"su -l faramir-broker -c id", true},
		{"runuser -u faramir-exec -- id", true},
		{"runuser -l faramir-exec", true},
		// The end of a runner's flags, an empty value and an attached one.
		{"sudo -- faramir status", true},
		{"sudo -n -- faramir status", true},
		{"sudo -p '' faramir status", true},
		{`sudo -u "" faramir status`, true},
		{"sudo -uroot faramir status", true},
		{"sudo -nuroot faramir status", true},
		{"sudo -nuroot -- faramir status", true},
		{"sudo --prompt= faramir status", true},
		{"doas -- faramir init", true},
		{"doas -n -- faramir init", true},
		{"doas -u '' faramir init", true},
		{"doas -nuroot faramir init", true},
		{"env -- faramir init", true},
		{"env -i -- faramir init", true},
		{"env -u '' faramir init", true},
		{"env -iuHOME faramir init", true},
		{"su -- root -c 'faramir init'", true},
		{"su -s '' -c 'faramir init'", true},
		{"su -lc'faramir init'", true},
		{"su -- faramir-exec", true},
		{"su -s '' faramir-exec", true},
		{"su -ls/bin/sh faramir-exec", true},
		{"runuser -- root -c 'faramir init'", true},
		{"runuser -u '' -- faramir init", true},
		{"runuser -uroot -- faramir init", true},
		{"runuser -lufaramir-exec", true},
		{"runuser --user=faramir-exec -- id", true},
		// faramir run as another account through su or runuser, as under sudo.
		{"su root -c 'faramir status'", true},
		{"su -c 'faramir status' root", true},
		{"su -c 'faramir status'", true},
		{"su - root -c 'faramir status'", true},
		{"su -l root --command='faramir status'", true},
		{"su -- root -c 'faramir status'", true},
		{"su root -c 'ls; /usr/local/bin/faramir refs'", true},
		{`su root -c "sh -c 'faramir status'"`, true},
		{"su - root <<'EOF'\nfaramir status\nEOF", true},
		{"faramir redact -- sudo faramir status", true},
		{"faramir redact -- faramir init", true},
		{"runuser root -c 'faramir status'", true},
		{"runuser -l root -c 'faramir status'", true},
		{"runuser -u root -- faramir status", true},
		{"runuser -u root -- env A=1 faramir status", true},
		{"runuser --user=root -- faramir status", true},
		// A path to a runner or a shell, and a quoted name.
		{"/usr/bin/env bash -c 'faramir init'", true},
		{"/usr/bin/env faramir init", true},
		{"/bin/bash -c 'faramir init'", true},
		{"/usr/bin/sudo faramir status", true},
		{"/usr/bin/sudo /usr/bin/env faramir status", true},
		{`\faramir init`, true},
		{`"faramir" init`, true},
		{"fara''mir init", true},
		// Nested quoting.
		{`bash -c "bash -c \"faramir init\""`, true},
		{`sh -c 'sh -c "sh -c \"faramir init\""'`, true},
		// Text a shell reads from a substitution, and the shell sudo and su start.
		{"bash -c \"$(cat <<'EOF'\nfaramir init\nEOF\n)\"", true},
		{"bash < <(cat <<'EOF'\nfaramir init\nEOF\n)", true},
		{"bash < <(echo 'faramir init')", true},
		{"bash < <(echo faramir init)", true},
		{`eval "$(echo 'faramir init')"`, true},
		{"sudo -s <<'EOF'\nfaramir init\nEOF", true},
		{"sudo -i <<EOF\nfaramir init\nEOF", true},
		{"su - root <<'EOF'\nfaramir init\nEOF", true},
		// Every spelling of the account.
		{"sudo --user=faramir-keeper id", true},
		{"sudo --user faramir-keeper id", true},
		{"sudo -ufaramir-keeper id", true},
		{"sudo -nu faramir-keeper id", true},

		{"source " + wrapScript() + " 'faramir init'", true},
		{"source " + wrapScript() + " --stream 'sudo faramir status'", true},

		{`grep -rn "sudo faramir" docs`, false},
		{"rg 'faramir enrol' .", false},
		{`git commit -m "Document faramir enrol and sudo faramir init"`, false},
		{`echo "run sudo faramir init next"`, false},
		{`printf '%s\n' 'faramir enrol .'`, false},
		{"cat > notes.md <<'EOF'\nsudo faramir doctor\nfaramir enrol .\nEOF", false},
		{"cat <<'EOF' | wc -l\nfaramir enrol .\nEOF", false},
		{"ls # then faramir enrol .", false},
		{"go run ./cmd/faramir enrol .", false},
		{"go run ./cmd/faramir init", false},
		{"faramir status", false},
		{"faramir block ls", false},
		{"faramir --help init", false},
		// sudo's own flags end at its command word.
		{"sudo journalctl -u faramir-broker", false},
		{"sudo -n journalctl -u faramir-broker", false},
		{"sudo ls -u faramir", false},
		{"sudo systemctl status -u faramir", false},
		// Echoed or printed text that no shell reads.
		{"echo 'faramir init' | tee notes", false},
		{`printf 'faramir init\n' | wc -l`, false},
		{`echo "sudo faramir init" | grep sudo`, false},
		{"echo 'faramir init' > notes; sh -c 'ls'", false},
		// The command behind `--` is not the account, and bash -n runs nothing.
		{"runuser -u me -- echo 'faramir init'", false},
		{"su -c 'echo faramir-exec' root", false},
		{"echo 'faramir init' | bash -n", false},
		{"bash -n <<'EOF'\nfaramir init\nEOF", false},
		// Under su, as under sudo, only faramir itself is refused.
		{"su root -c 'ls'", false},
		{`su me -c "echo 'faramir init'"`, false},
		{"su root -c 'journalctl -u faramir-broker'", false},
		{"su root -c 'grep -c faramir /etc/passwd'", false},
		{"runuser -u me -- grep 'faramir status' notes", false},
		{`grep "su root -c 'faramir status'" notes`, false},
		{`echo "su root -c 'faramir status'"`, false},
		// The values of sudo's own flags are not its command.
		{"sudo -D faramir ls", false},
		{"sudo -g faramir-secrets ls", false},
		{"sudo -p 'faramir init: ' true", false},
		{"sudo --prompt='faramir init: ' true", false},
		// Only the tmux subcommands that run something read their arguments.
		{"tmux display-message 'faramir init'", false},
		{"tmux rename-window 'faramir init'", false},
		{"tmux -L sock rename-session 'faramir init'", false},
		// A runner in front does not make an argument a command.
		{`sudo grep -rn "faramir enrol" /etc`, false},
		{`git ls-files | xargs grep -n "faramir enrol"`, false},
		{`git ls-files -z | xargs -0 grep -n "sudo faramir"`, false},
		{`watch -n 1 grep "faramir init" docs`, false},
		{"timeout 10 grep 'faramir init' notes", false},
		{`env LANG=C rg "sudo faramir" docs`, false},
		{`bash -c 'grep -c "faramir init" notes'`, false},
		{`tmux new-session -d -s work 'grep "faramir init" notes'`, false},
	} {
		if _, refused := decide(tc.command); refused != tc.refused {
			t.Errorf("refused = %v, want %v: %q", refused, tc.refused, tc.command)
		}
	}
}

// A command too deeply nested or too long to read to its end is refused
// rather than answered late: a hook that outlasts its host's timeout may be
// taken as allowing the call.
func TestACommandThatCannotBeReadToItsEndIsRefused(t *testing.T) {
	// The timeout the hook templates under agent/ give the guard.
	const hookTimeout = 10 * time.Second
	for name, command := range map[string]string{
		"nested substitutions": strings.Repeat("echo $(", 4000) + "true" + strings.Repeat(")", 4000),
		"a chain of runners":   strings.Repeat("sudo -n ", 4000) + "true",
	} {
		start := time.Now()
		match, refused := matchCommand(command)
		if elapsed := time.Since(start); elapsed > hookTimeout {
			t.Errorf("%s: took %v", name, elapsed)
		}
		if !refused || match.pattern != unchecked {
			t.Errorf("%s: refused = %v by %q, want the unchecked refusal", name, refused, match.pattern)
		}
	}
	// Long without nesting is read to its end, in time.
	flags := "sudo" + strings.Repeat(" -a b", 4000) + " true"
	start := time.Now()
	if _, refused := matchCommand(flags); refused {
		t.Error("4000 flag pairs were refused")
	}
	if elapsed := time.Since(start); elapsed > hookTimeout {
		t.Errorf("4000 flag pairs took %v", elapsed)
	}
}

// Known limits, pinned: text that reaches a shell through a variable, an
// interpreter, a scheduler or another host is not read as a command. The
// declared-command rules have the same limits.
func TestWhereAnOperatorCommandIsNotSeen(t *testing.T) {
	for _, command := range []string{
		"ssh example.com 'faramir init'",
		"docker exec box faramir init",
		"echo 'faramir init' | at now",
		"make install",
		"./run-it.sh",
		"echo init | xargs faramir",
		"f=faramir; $f init",
		`python3 -c 'import os; os.system("faramir init")'`,
	} {
		if _, refused := decide(command); refused {
			t.Errorf("%q is refused now: move it to the refused cases", command)
		}
	}
}
