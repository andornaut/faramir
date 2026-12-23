package broker

import (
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
		{[]string{"find", ".", "-exec", "faramir", "init", ";"}, true},
		{[]string{"bash", "-c", "bash <<'EOF'\nfaramir init\nEOF"}, true},
		{[]string{"bash", "-c", "cat <<'EOF' | sh\nfaramir init\nEOF"}, true},

		{[]string{"grep", "-rn", "sudo faramir", "docs"}, false},
		{[]string{"git", "commit", "-m", "Document faramir enrol and sudo faramir init"}, false},
		{[]string{"echo", "faramir init"}, false},
		{[]string{"printf", "%s\n", "ls; faramir init"}, false},
		{[]string{"sh", "-c", "cat > notes.md <<'EOF'\nsudo faramir doctor\nEOF"}, false},
		{[]string{"sh", "-c", "grep -c 'faramir enrol' README.md"}, false},
		{[]string{"go", "run", "./cmd/faramir", "init"}, false},
		{[]string{"faramir", "status"}, false},
	} {
		if _, refused := check.refuses(tc.cmd, "/tmp"); refused != tc.refused {
			t.Errorf("refused = %v, want %v: %q", refused, tc.refused, tc.cmd)
		}
	}
}
