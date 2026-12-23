package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andornaut/faramir/internal/hostlayout"
)

// The secrets group holds nologin service accounts and belongs below GID_MIN.
// The wrong number warns about a group that is fine, or stays quiet about one
// that will collide.
func TestFirstLoginGIDIsReadFromLoginDefs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    int
	}{
		{
			// What Debian and Ubuntu ship, which is why GID_MIN is read.
			name: "shipped",
			content: "UID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\n" +
				"GID_MIN\t\t\t 1000\nGID_MAX\t\t\t60000\n" +
				"#SYS_GID_MIN\t\t  100\n#SYS_GID_MAX\t\t  999\n",
			want: 1000,
		},
		{
			name:    "raised",
			content: "GID_MIN 5000\n",
			want:    5000,
		},
		{
			// Prefixed, so the field name does not match.
			name:    "commented out",
			content: "#GID_MIN 5000\n",
			want:    1000,
		},
		{
			name:    "unparseable",
			content: "GID_MIN notanumber\n",
			want:    1000,
		},
		{
			name:    "absent",
			content: "UID_MIN 1000\n",
			want:    1000,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "login.defs")
			if err := os.WriteFile(path, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			previous := loginDefs
			t.Cleanup(func() { loginDefs = previous })
			loginDefs = path

			if got := firstLoginGID(); got != tc.want {
				t.Errorf("firstLoginGID() = %d, want %d", got, tc.want)
			}
		})
	}
}

// The answer decides whether the secrets group is reported as
// misallocated.
func TestFirstLoginGIDWithoutLoginDefs(t *testing.T) {
	previous := loginDefs
	t.Cleanup(func() { loginDefs = previous })
	loginDefs = filepath.Join(t.TempDir(), "absent")

	if got := firstLoginGID(); got != 1000 {
		t.Errorf("firstLoginGID() = %d, want 1000", got)
	}
}

// A dry run on a host with no install reports the accounts it would create, so
// the membership one of them would gain is part of that report. Asking the
// system about an account that is not there answered with "unknown user
// faramir-keeper" and ended the run, which left the one host where previewing
// matters unable to preview.
func TestADryRunReportsAMembershipForAnAccountThatIsNotThereYet(t *testing.T) {
	const absent = "faramir-no-such-account-for-tests"

	dry := &runner{opts: Options{DryRun: true}}
	switch changed, err := dry.ensureInGroup(absent, "faramir-no-such-group-for-tests"); {
	case err != nil:
		t.Fatalf("a dry run failed over an absent account: %v", err)
	case !changed:
		t.Error("the membership it would add was not reported as a change")
	}

	wet := &runner{opts: Options{}}
	if _, err := wet.ensureInGroup(absent, "faramir-no-such-group-for-tests"); err == nil {
		t.Error("a real run said nothing about an account that is not there")
	}
}

// Only the executor keeps anything under ~/.ssh: the broker's key is at
// Layout.SSHKey, so an empty directory in its home is not created.
func TestOnlyTheExecutorGetsAnSSHDirectory(t *testing.T) {
	run := &runner{layout: hostlayout.Layout{BrokerUser: "br", KeeperUser: "kp", ExecUser: "ex"}}
	for _, account := range run.serviceAccounts() {
		if want := account.name == "ex"; account.sshDir != want {
			t.Errorf("%s: sshDir = %v, want %v", account.name, account.sshDir, want)
		}
	}
}
