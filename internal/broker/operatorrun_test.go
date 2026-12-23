package broker

import (
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/denyrules"
)

// The broker refuses an operator command where the brokered argv would run it,
// and not where an argument only quotes one.
func TestTheBrokerRefusesAnOperatorCommandOnlyWhereItRuns(t *testing.T) {
	check := newDeclaredCheck(denyrules.ActionRules())
	for _, tc := range []struct {
		cmd     []string
		refused bool
	}{
		{[]string{"faramir", "init"}, true},
		{[]string{"/usr/local/bin/faramir", "enrol", "."}, true},
		{[]string{"sudo", "faramir", "status"}, true},
		{[]string{"sudo", "-n", "/usr/local/bin/faramir", "status"}, true},
		{[]string{"sudo", "-u", "faramir-keeper", "id"}, true},
		{[]string{"env", "A=1", "faramir", "init"}, true},
		{[]string{"timeout", "5", "faramir", "init"}, true},
		{[]string{"xargs", "faramir", "init"}, true},
		{[]string{"sh", "-c", "ls; faramir init"}, true},
		{[]string{"bash", "-lc", "echo $(sudo faramir status)"}, true},
		{[]string{"sudo", "sh", "-c", "if true; then faramir init; fi"}, true},
		{[]string{"sh", "-c", "eval 'faramir init'"}, true},
		{[]string{"sh", "-c", "echo 'faramir init' | sh"}, true},
		{[]string{"bash", "-c", `printf 'faramir init\n' | sudo bash -s`}, true},
		{[]string{"sh", "-c", "echo 'faramir init' | tee notes"}, false},
		{[]string{"find", ".", "-exec", "faramir", "init", ";"}, true},
		{[]string{"bash", "-c", "bash <<'EOF'\nfaramir init\nEOF"}, true},
		{[]string{"bash", "-c", "cat <<'EOF' | sh\nfaramir init\nEOF"}, true},
		{[]string{"watch", "faramir", "init"}, true},
		{[]string{"watch", "-n", "1", "faramir init"}, true},
		{[]string{"su", "-c", "faramir init"}, true},
		{[]string{"script", "-c", "faramir init", "/dev/null"}, true},
		{[]string{"tmux", "send-keys", "-t", "work", "faramir init", "Enter"}, true},
		{[]string{"runuser", "-u", "root", "--", "faramir", "init"}, true},
		{[]string{"pkexec", "faramir", "init"}, true},
		{[]string{"systemd-run", "--user", "faramir", "init"}, true},
		{[]string{"setpriv", "--reuid", "0", "faramir", "init"}, true},
		{[]string{"strace", "-o", "out", "faramir", "init"}, true},
		{[]string{"flock", "/tmp/lock", "faramir", "init"}, true},
		{[]string{"chronic", "faramir", "init"}, true},
		{[]string{"parallel", "faramir", "init", ":::", "a"}, true},
		{[]string{"/usr/bin/env", "bash", "-c", "faramir init"}, true},
		{[]string{"/usr/bin/sudo", "/usr/bin/env", "faramir", "status"}, true},
		{[]string{"bash", "-c", `\faramir init`}, true},
		{[]string{"bash", "-c", `bash -c "bash -c \"faramir init\""`}, true},
		{[]string{"bash", "-c", "trap 'faramir init' EXIT"}, true},
		{[]string{"bash", "-c", "$(cat <<'EOF'\nfaramir init\nEOF\n)"}, true},
		{[]string{"bash", "-c", "bash < <(echo faramir init)"}, true},
		{[]string{"bash", "-c", "sudo -s <<'EOF'\nfaramir init\nEOF"}, true},
		{[]string{"sudo", "--", "faramir", "status"}, true},
		{[]string{"sudo", "-n", "--", "faramir", "status"}, true},
		{[]string{"sudo", "-p", "", "faramir", "status"}, true},
		{[]string{"sudo", "-nuroot", "faramir", "status"}, true},
		{[]string{"doas", "-n", "--", "faramir", "init"}, true},
		{[]string{"doas", "-u", "", "faramir", "init"}, true},
		{[]string{"env", "-i", "--", "faramir", "init"}, true},
		{[]string{"env", "-u", "", "faramir", "init"}, true},
		{[]string{"env", "-iuHOME", "faramir", "init"}, true},
		{[]string{"su", "--", "root", "-c", "faramir init"}, true},
		{[]string{"su", "-s", "", "-c", "faramir init"}, true},
		{[]string{"su", "-lcfaramir init"}, true},
		{[]string{"su", "-s", "", "faramir-exec"}, true},
		{[]string{"runuser", "-u", "", "--", "faramir", "init"}, true},
		{[]string{"runuser", "-uroot", "--", "faramir", "init"}, true},
		{[]string{"runuser", "-u", "me", "--", "echo", "faramir init"}, false},
		{[]string{"sh", "-c", "echo 'faramir init' | bash -n"}, false},
		{[]string{"su", "root", "-c", "faramir status"}, true},
		{[]string{"su", "-c", "faramir status", "root"}, true},
		{[]string{"su", "-", "root", "-c", "faramir status"}, true},
		{[]string{"su", "-l", "root", "--command=faramir status"}, true},
		{[]string{"su", "--", "root", "-c", "faramir status"}, true},
		{[]string{"runuser", "-l", "root", "-c", "faramir status"}, true},
		{[]string{"runuser", "-u", "root", "--", "faramir", "status"}, true},
		{[]string{"sh", "-c", "su - root <<'EOF'\nfaramir status\nEOF"}, true},
		{[]string{"su", "root", "-c", "ls"}, false},
		{[]string{"su", "me", "-c", "echo 'faramir init'"}, false},
		{[]string{"grep", "su root -c 'faramir status'", "notes"}, false},
		{[]string{"su", "--command=faramir init"}, true},
		{[]string{"env", "-S", "A=1 faramir init"}, true},
		{[]string{"screen", "-S", "work", "-X", "stuff", `faramir init\n`}, true},
		{[]string{"sudo", "su", "-", "faramir-exec"}, true},
		{[]string{"runuser", "-u", "faramir-exec", "--", "id"}, true},
		{[]string{"sudo", "--user=faramir-keeper", "id"}, true},
		{[]string{"sudo", "-ufaramir-keeper", "id"}, true},
		{append(strings.Fields(strings.Repeat("sudo -n ", 4000)), "true"), true},

		{[]string{"grep", "-rn", "sudo faramir", "docs"}, false},
		{[]string{"git", "commit", "-m", "Document faramir enrol and sudo faramir init"}, false},
		{[]string{"echo", "faramir init"}, false},
		{[]string{"printf", "%s\n", "ls; faramir init"}, false},
		{[]string{"sh", "-c", "cat > notes.md <<'EOF'\nsudo faramir doctor\nEOF"}, false},
		{[]string{"sh", "-c", "grep -c 'faramir enrol' README.md"}, false},
		{[]string{"go", "run", "./cmd/faramir", "init"}, false},
		{[]string{"faramir", "status"}, false},
		{[]string{"sudo", "journalctl", "-u", "faramir-broker"}, false},
		{[]string{"sudo", "ls", "-u", "faramir"}, false},
		{[]string{"sudo", "-D", "faramir", "ls"}, false},
		{[]string{"sudo", "-g", "faramir-secrets", "ls"}, false},
		{[]string{"sudo", "-p", "faramir init: ", "true"}, false},
		{[]string{"tmux", "display-message", "faramir init"}, false},
		{[]string{"tmux", "rename-window", "faramir init"}, false},
		{[]string{"sudo", "systemctl", "status", "-u", "faramir"}, false},
		{[]string{"xargs", "-0", "grep", "-n", "faramir enrol"}, false},
		{[]string{"sudo", "grep", "-rn", "faramir enrol", "/etc"}, false},
		{[]string{"ssh", "example.com", "faramir init"}, false},
	} {
		if _, refused := check.refuses(tc.cmd, "/tmp"); refused != tc.refused {
			t.Errorf("refused = %v, want %v: %q", refused, tc.refused, tc.cmd)
		}
	}
}
