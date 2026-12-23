package guard

import "testing"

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
	} {
		if _, refused := decide(tc.command); refused != tc.refused {
			t.Errorf("refused = %v, want %v: %q", refused, tc.refused, tc.command)
		}
	}
}

// Known limits, pinned: text that reaches a shell through a pipe, a variable
// or an interpreter is not read as a command. The declared-command rules have
// the same limits.
func TestWhereAnOperatorCommandIsNotSeen(t *testing.T) {
	for _, command := range []string{
		"echo 'faramir init' | sh",
		"echo init | xargs faramir",
		"f=faramir; $f init",
		`python3 -c 'import os; os.system("faramir init")'`,
	} {
		if _, refused := decide(command); refused {
			t.Errorf("%q is refused now: move it to the refused cases", command)
		}
	}
}
