package install

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andornaut/faramir/internal/hostfs"
	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/knownhosts"
)

func knownHostPublicKey(t *testing.T, key any) string {
	t.Helper()
	public, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(public.Marshal())
}

// Without the flag nothing is written and nothing is reported: on the usual host
// /etc/ssh/ssh_known_hosts already covers every account, and a line on every
// install saying what was not done is noise.
func TestStepKnownHostsIsSilentWithoutTheFlag(t *testing.T) {
	run := &runner{layout: hostlayout.Layout{ExecUser: "faramir-exec"}, fs: hostfs.FS{DryRun: true}}

	if err := run.stepKnownHosts(); err != nil {
		t.Fatal(err)
	}
	if len(run.report.Steps) != 0 {
		t.Errorf("reported %v for an install that pinned nothing", run.report.Steps)
	}
}

// The count and both paths are reported, the operator otherwise having no way to
// see that what was pinned is what they named.
func TestStepKnownHostsReportsWhatWasPinnedAndFromWhere(t *testing.T) {
	source := filepath.Join(t.TempDir(), "known_hosts")
	body := "host.example.com ssh-ed25519 " + knownHostPublicKey(t, ed25519.PublicKey(make([]byte, 32))) + "\n"
	if err := os.WriteFile(source, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	run := &runner{
		layout:  hostlayout.Layout{ExecUser: "faramir-exec"},
		opts:    Options{KnownHosts: source, DryRun: true},
		fs:      hostfs.FS{DryRun: true},
		execUID: hostfs.Keep, execGID: hostfs.Keep,
	}

	if err := run.stepKnownHosts(); err != nil {
		t.Fatal(err)
	}
	if len(run.report.Steps) != 1 {
		t.Fatalf("reported %d steps, want 1", len(run.report.Steps))
	}
	detail := run.report.Steps[0].Detail
	for _, want := range []string{"/var/lib/faramir-exec/.ssh/known_hosts", "1 host key(s)", source} {
		if !strings.Contains(detail, want) {
			t.Errorf("step detail does not say %q: %s", want, detail)
		}
	}
	if len(run.report.Warnings) != 0 {
		t.Errorf("warned about a file that holds a host key: %v", run.report.Warnings)
	}
}

// The file is replaced whole, so pinning an empty one removes what an earlier run
// pinned. The warning has to say that: "pins none" reads as a write that changed
// nothing, and the fleet is unreachable either way.
func TestStepKnownHostsWarnsWhenTheFilePinsNothing(t *testing.T) {
	source := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(source, []byte("# collected nothing yet\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := &runner{
		layout:  hostlayout.Layout{ExecUser: "faramir-exec"},
		opts:    Options{KnownHosts: source, DryRun: true},
		fs:      hostfs.FS{DryRun: true},
		execUID: hostfs.Keep, execGID: hostfs.Keep,
	}

	if err := run.stepKnownHosts(); err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(run.report.Warnings, "\n")
	if !strings.Contains(warnings, "pins nothing") {
		t.Errorf("warned about an empty file without saying it removes what was "+
			"pinned: %v", run.report.Warnings)
	}
	if !strings.Contains(warnings, knownhosts.GlobalFile) {
		t.Errorf("warning does not name what is left verifying the fleet: %s", warnings)
	}
}

// Invalid --known-hosts inputs are checked where the answer
// costs nothing. stepKnownHosts runs after the age key, the sops rule, the
// binary, the config and the SSH key are written, so the same refusal raised
// there is a host part way provisioned for a path typed wrong.
func TestKnownHostsIsJudgedBeforeAnythingIsWritten(t *testing.T) {
	dir := t.TempDir()
	privateKey := filepath.Join(dir, "the-key-beside-it")
	if err := os.WriteFile(privateKey,
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prose := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(prose, []byte("just some prose\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(dir, "malformed-hosts")
	if err := os.WriteFile(malformed, []byte("host.example.com ssh-ed25519 YWJj\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, path, wantErr string }{
		{"a file that is not there", filepath.Join(dir, "gone"), "no such file"},
		{"the private key rather than the host keys", privateKey, "holds a private key"},
		{"a file that is not known_hosts at all", prose, "is not a known_hosts entry"},
		{"a malformed public host key", malformed, "is not a known_hosts entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Through preflight rather than the reader it calls, so what this
			// holds is that the refusal comes before anything is written: a test
			// against the reader alone passes however late it is asked.
			run := &runner{opts: Options{KnownHosts: tc.path, DryRun: true,
				AgentUser: currentUserName(t)}}

			err := run.preflight()

			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if !strings.Contains(err.Error(), "--known-hosts") {
				t.Errorf("the refusal does not name the flag: %v", err)
			}
		})
	}

	// Naming none is not a refusal: the option is optional, and leaving it out
	// keeps whatever the executor already has pinned.
	run := &runner{opts: Options{DryRun: true, AgentUser: currentUserName(t)}}
	if err := run.preflight(); err != nil && strings.Contains(err.Error(), "--known-hosts") {
		t.Errorf("no --known-hosts was refused: %v", err)
	}
}

// currentUserName is an account preflight will accept: it must exist and must
// not be root, and a dry run is what lets the rest of preflight be reached
// without being root.
func currentUserName(t *testing.T) string {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Skipf("no current user: %v", err)
	}
	if me.Username == "root" {
		t.Skip("preflight refuses root as the agent account")
	}
	return me.Username
}
