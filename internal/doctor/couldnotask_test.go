package doctor

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/agentcfg"
	"github.com/andornaut/faramir/internal/config"
)

// The liveness probe covers every account a check asks as, and is not put at
// all without root, where each check reports that for itself.
func TestUnaskableNamesTheAccountsThatDoNotAnswer(t *testing.T) {
	opts := Options{AgentUser: "op", BrokerUser: "br", KeeperUser: "ke", ExecUser: "ex"}
	answers := func(account string) bool { return account == "op" || account == "ke" }

	dead := unaskable(opts, true, answers)
	if len(dead) != 2 || !dead["br"] || !dead["ex"] {
		t.Errorf("dead = %v, want the broker and the executor", dead)
	}
	if dead := unaskable(opts, false, answers); dead != nil {
		t.Errorf("dead = %v without root, want none probed", dead)
	}
}

// A refusal from an account nothing can run as is the asking failing. Each of
// these read it as an answer: a pass, a failure or a remedy for a mode.
func TestAnExecutorNothingCanRunAsIsUnasked(t *testing.T) {
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, []byte("key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Ssh.Key = key
	current, err := user.Current()
	if err != nil {
		t.Skip("no current account to stand in for the agent")
	}
	if _, err := os.Stat(current.HomeDir); err != nil {
		t.Skip("the current account has no home")
	}
	dead := map[string]bool{"ex": true}
	for _, tc := range []struct {
		name string
		run  func(*Report)
	}{
		{"known hosts", func(r *Report) {
			diagnoseKnownHosts(r, Options{ExecUser: "ex", deadProbers: dead}, cfg)
		}},
		{"ssh key", func(r *Report) {
			diagnoseSSHKey(r, Options{ExecUser: "ex", AgentUser: "op", deadProbers: dead}, cfg)
		}},
		{"agent keys", func(r *Report) {
			diagnoseOperatorKeys(r, Options{ExecUser: "ex", AgentUser: current.Username, deadProbers: dead})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report Report
			tc.run(&report)
			got := only(t, report)
			if got.Status != StatusWarn || report.NotAsked != 1 || report.Failed {
				t.Errorf("status %q, %d unasked, failed %v; want one unasked warning: %s",
					got.Status, report.NotAsked, report.Failed, got.Detail)
			}
			if !strings.Contains(got.Detail, "cannot run as ex") {
				t.Errorf("the detail does not say why: %s", got.Detail)
			}
		})
	}
}

// unreadRecord is a config directory whose enrolment record cannot be read,
// which without root is every install: the record is 0600 root.
func unreadRecord(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(agentcfg.EnrolledPath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The trees are named by the record, so a check that could not read it has
// examined the home alone and must not pass on that.
func TestAnUnreadEnrolmentRecordIsNotAPass(t *testing.T) {
	home := t.TempDir()
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	body := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"faramir guard"}]}]}}`
	if err := os.WriteFile(settings, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		check string
		run   func(*Report, string)
	}{
		{"hook reach", func(r *Report, dir string) { reportHookReach(r, home, dir) }},
		{"agent file ownership", func(r *Report, dir string) {
			reportEditableFiles(r, home, os.Getuid(), Options{ConfigFile: filepath.Join(dir, "config.toml")})
		}},
		{"agent rules", func(r *Report, dir string) { reportEnrolledAgentRules(r, home, dir) }},
	} {
		t.Run(tc.check, func(t *testing.T) {
			var report Report
			tc.run(&report, unreadRecord(t))
			if report.NotAsked != 1 {
				t.Errorf("NotAsked = %d, want 1: %+v", report.NotAsked, report.Findings)
			}
			warned := false
			for _, finding := range findings(report, tc.check) {
				warned = warned || (finding.Status == StatusWarn && strings.Contains(finding.Detail, "enrol"))
			}
			if !warned {
				t.Errorf("no warning names the unread record: %+v", report.Findings)
			}
		})
	}
}

// An entry whose paths are absent is not judged, and one that could not be
// examined is unasked. Neither is a host with no derived entries.
func TestADerivedEntryThatWasNotJudgedIsNotReportedAsNone(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	absent := derivedReport(config.BlockedPath{
		Path: filepath.Join(dir, "gone"), DerivedFrom: filepath.Join(dir, "gone.link"),
	})
	if got := only(t, absent); got.Status != StatusOK || !strings.Contains(got.Detail, "1 derived entry not judged") {
		t.Errorf("absent paths reported as %q: %s", got.Status, got.Detail)
	}

	// ENOTDIR: a lookup that failed for a reason other than absence, as root too.
	unread := derivedReport(config.BlockedPath{
		Path: filepath.Join(file, "under"), DerivedFrom: filepath.Join(file, "link"),
	})
	if got := only(t, unread); got.Status != StatusWarn || unread.NotAsked != 1 {
		t.Errorf("unexaminable paths reported as %q, %d unasked: %s", got.Status, unread.NotAsked, got.Detail)
	}
}

// A probe that stays in the store is a ref the broker keeps serving, so a
// failed removal is said. One already gone is not a failure.
func TestAProbeThatCouldNotBeRemovedIsReported(t *testing.T) {
	held := t.TempDir()
	if err := os.WriteFile(filepath.Join(held, "inside"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var report Report
	removeProbe(&report, held)
	if got := only(t, report); got.Status != StatusWarn || !strings.Contains(got.Detail, held) {
		t.Errorf("status %q, want a warning naming the file: %s", got.Status, got.Detail)
	}

	var gone Report
	removeProbe(&gone, filepath.Join(held, "absent"))
	if len(gone.Findings) != 0 {
		t.Errorf("a probe already gone was reported: %+v", gone.Findings)
	}
}
