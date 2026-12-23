package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/cli"
	"github.com/andornaut/faramir/internal/sopstest"
	"github.com/andornaut/faramir/internal/testio"
)

// A topic help cannot find is a wrong invocation, as the same word is after
// `faramir`: cobra's own answer is the nearest command's help and exit 0.
func TestHelpRefusesACommandThatIsNotThere(t *testing.T) {
	for _, args := range [][]string{{"help", "bogus"}, {"help", "block", "bogus"}} {
		said, code := testio.CaptureStderr(t, func() int { return run(args) })
		if code != 2 {
			t.Errorf("faramir %s = %d, want 2", strings.Join(args, " "), code)
		}
		if !strings.Contains(said, `unknown command "bogus"`) {
			t.Errorf("faramir %s wrote %q, want it to name the word", strings.Join(args, " "), said)
		}
	}
	_, code := testio.CaptureStdout(t, func() int { return run([]string{"help", "block", "ls"}) })
	if code != 0 {
		t.Errorf("faramir help block ls = %d, want 0", code)
	}
}

// The help says which operator commands need no root, and the guard leaves the
// same ones open to the agent.
func TestTheOperatorGroupTitleNamesTheReadOnlyCommands(t *testing.T) {
	title := operatorGroupTitle()
	for _, name := range cli.ReadOnly {
		if !strings.Contains(title, name) {
			t.Errorf("title %q does not name %q", title, name)
		}
	}
	const want = "Operator commands (need root, except doctor, block ls, link ls and reader ls):"
	if title != want {
		t.Errorf("title = %q, want %q", title, want)
	}
}

// Both root refusals open the way every other failure does: the command, a
// colon, the reason.
func TestARootRefusalIsLabelledLikeAnyOtherFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is not refused")
	}
	said, _ := testio.CaptureStderr(t, func() int {
		requireRootToAnswer("sudo ls")
		requireRoot("logs")
		return 0
	})
	for _, label := range []string{"sudo ls", "logs"} {
		if want := "faramir " + label + ": must run as root"; !strings.Contains(said, want) {
			t.Errorf("wrote %q, want it to contain %q", said, want)
		}
	}
}

// The listing's --json prints the questions, not the broker's reply around
// them.
func TestSudoLsDescribesWhatItsJSONHolds(t *testing.T) {
	if usage := newSudoListCmd().Flags().Lookup("json").Usage; !strings.Contains(usage, "questions") {
		t.Errorf("--json reads %q, want it to name the questions", usage)
	}
}

// A refusal is one line saying why. The helper runs outside the root command,
// so cobra's "Error:" line and usage block are its own to silence.
func TestAPamRefusalPrintsNoUsage(t *testing.T) {
	t.Setenv("PAM_TYPE", "session")
	said, code := testio.CaptureStderr(t, func() int { return runPamEscalateCommand(nil) })
	if code == 0 {
		t.Fatal("authenticated a sudo outside the auth stage")
	}
	if strings.Contains(said, "Usage:") || strings.Contains(said, "Error:") {
		t.Errorf("wrote %q, want the reason alone", said)
	}
}

// The readers go through the writer every other listing uses, so the document
// is indented like theirs and a failed write is not a success.
func TestReaderLsPrintsItsJSONLikeTheOtherListings(t *testing.T) {
	dir := t.TempDir()
	atConfigDir(t, dir)
	sopstest.WriteRule(t, filepath.Join(dir, ".sops.yaml"), recipientOne)
	out, code := testio.CaptureStdout(t, func() int { return runReaderList(readerFlags{json: true}) })
	if code != 0 {
		t.Fatalf("exit %d, want 0: %s", code, out)
	}
	if want := "[\n  \"" + recipientOne + "\"\n]\n"; out != want {
		t.Errorf("printed %q, want %q", out, want)
	}
}

// A reason quotes a file name, and a terminal obeys what it is sent.
func TestUnresolvedReasonsAreEscaped(t *testing.T) {
	said, _ := testio.CaptureStderr(t, func() int {
		printUnresolved([]string{"/etc/faramir/secrets/a\x1b[2J.sops.yaml: unreadable"})
		return 0
	})
	if strings.Contains(said, "\x1b") || !strings.Contains(said, `\x1b[2J`) {
		t.Errorf("wrote %q, want the escape shown, not sent", said)
	}
}
