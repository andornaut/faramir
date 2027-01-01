package broker

// The --check path.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/brokercheck"
	"github.com/andornaut/faramir/internal/escalation"
)

func TestCheckPrintsOneJSONObject(t *testing.T) {
	s := newServer(t, map[string]string{"a/b": "hunter2-correct-horse"})
	body, code := s.CheckOutput()
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("not one JSON object: %v\n%s", err, body)
	}
	if _, ok := out["secrets"]; !ok {
		t.Errorf("no secrets key: %s", body)
	}
}

func TestCheckNamesTheRefusedRefsAndTheReason(t *testing.T) {
	s := newServer(t, map[string]string{"tiny": "abc"})
	body, _ := s.CheckOutput()
	if !strings.Contains(string(body), "tiny") {
		t.Errorf("the refused ref was not named: %s", body)
	}
	if !strings.Contains(string(body), "shorter than") {
		t.Errorf("the reason was not given: %s", body)
	}
}

// The config parses, but a command injecting that ref fails at runtime.
func TestCheckExitsNonZeroWhenARefWasRefused(t *testing.T) {
	s := newServer(t, map[string]string{"tiny": "abc"})
	if _, code := s.CheckOutput(); code == 0 {
		t.Error("--check succeeded with a refused ref")
	}
}

// init and doctor judge a failed --check by its report, so a cause the report
// leaves out is one they pass over. Each is put beside a ref too short to
// redact, which init finishes over when it is the only one.
func TestEveryCauseOfAFailedCheckIsInItsReport(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	// grant installs the whole escalation arrangement, for a case to break.
	grant := func(t *testing.T, s *Server) {
		t.Helper()
		dir := t.TempDir()
		helper := filepath.Join(dir, "pam-escalate")
		if err := os.WriteFile(helper, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		s.Config.Sudo.ExecUser, s.Config.Sudo.Helper = "ex", helper
		s.Config.Sudo.PamService = "no-such-service-faramir-test"
		s.Escalation = escalation.New(s.Config.Sudo)
	}
	for _, tc := range []struct {
		name    string
		apply   func(*testing.T, *Server)
		setting string
	}{
		{"nothing else", func(*testing.T, *Server) {}, ""},
		{"an SSH key that is not there", func(_ *testing.T, s *Server) {
			s.Config.Ssh.Key = missing
		}, brokercheck.SettingSSHKey},
		{"an SSH key that is not one", func(t *testing.T, s *Server) {
			t.Helper()
			s.Config.Ssh.Key = filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(s.Config.Ssh.Key, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, brokercheck.SettingSSHKey},
		{"a helper that is not there", func(t *testing.T, s *Server) {
			t.Helper()
			grant(t, s)
			s.Config.Sudo.Helper = missing
		}, brokercheck.SettingSudoHelper},
		{"no PAM stack", grant, brokercheck.SettingPamService},
		{"a notifier that is not there", func(t *testing.T, s *Server) {
			t.Helper()
			grant(t, s)
			s.Config.Sudo.NotifyCommand = []string{missing, "{prompt}"}
		}, brokercheck.SettingNotifier},
		{"an audit log that cannot be written", func(t *testing.T, s *Server) {
			t.Helper()
			if err := os.Mkdir(s.Config.Audit.LogPath, 0o755); err != nil {
				t.Fatal(err)
			}
		}, brokercheck.SettingAuditLog},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, map[string]string{"tiny": "abc", "a/b": "hunter2-correct-horse"})
			s.Config.Ssh.Key = ""
			tc.apply(t, s)

			body, code := s.CheckOutput()

			var report brokercheck.CheckReport
			if err := json.Unmarshal(body, &report); err != nil {
				t.Fatal(err)
			}
			if code == 0 || !report.Failing() {
				t.Errorf("exit = %d and the report says failing = %v, want both failed", code, report.Failing())
			}
			if report.Problems == nil {
				t.Error("problems is null rather than a list")
			}
			named := slices.ContainsFunc(report.Problems, func(p brokercheck.Problem) bool {
				return p.Setting == tc.setting && p.Reason != ""
			})
			if tc.setting != "" && !named {
				t.Errorf("problems = %v, want %s named with its reason", report.Problems, tc.setting)
			}
			if only := report.OnlyNotRedactable(); only != (tc.setting == "") {
				t.Errorf("OnlyNotRedactable() = %v with problems %v", only, report.Problems)
			}
		})
	}
}
