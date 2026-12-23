package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/hostlayout"
	"github.com/andornaut/faramir/internal/keygen"
	"github.com/andornaut/faramir/internal/sopstest"
)

// The rule is there or it is not, and without one sops refuses to encrypt a
// new file into the secrets directory. No systemd, accounts or root needed.
func TestDiagnoseSopsConfig(t *testing.T) {
	for _, tc := range []struct {
		name    string
		current bool
		want    Status
		says    []string
	}{
		{
			name: "the rule where it belongs", current: true,
			want: StatusOK, says: []string{"/.sops.yaml"},
		},
		{
			// Not an error: it just cannot encrypt a new file into the secrets
			// directory.
			name: "no rule at all",
			want: StatusWarn, says: []string{"no ", "cannot encrypt"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			layout := hostlayout.Layout{ConfigDir: dir}
			// The rule names the keeper's recipient, so only its presence varies;
			// TestDiagnoseSopsRecipients covers the rest.
			keeper := mintKey(t, dir)
			if tc.current {
				sopstest.WriteRule(t, layout.SopsConfigPath(), keeper)
			}

			var report Report
			diagnoseSopsConfig(&report, Options{ConfigFile: filepath.Join(dir, "config.toml"), KeeperUser: "faramir-keeper"}, nil)

			finding := onlyFinding(t, report, "sops config")
			if finding.Status != tc.want {
				t.Errorf("status = %q, want %q: %s", finding.Status, tc.want, finding.Detail)
			}
			for _, want := range tc.says {
				if !strings.Contains(finding.Detail, want) {
					t.Errorf("detail does not say %q: %s", want, finding.Detail)
				}
			}
			// Warn, never failed: none of these stops the broker serving.
			if report.Failed {
				t.Errorf("a sops rule finding failed the whole report: %s", finding.Detail)
			}
		})
	}
}

// mintKey puts an age key where diagnoseSopsConfig looks and returns the
// recipient a healthy rule has to list.
func mintKey(t *testing.T, configDir string) string {
	t.Helper()
	recipient, _, err := keygen.Age(filepath.Join(configDir, "age.key"))
	if err != nil {
		t.Fatal(err)
	}
	return recipient
}

// The keeper's key is where its config says, which need not be beside the
// config: the rule is judged against that key, as the `age key` check is.
func TestSopsRecipientsAreJudgedAgainstTheConfiguredKey(t *testing.T) {
	dir := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "keeper.key")
	recipient, _, err := keygen.Age(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	sopstest.WriteRule(t, hostlayout.Layout{ConfigDir: dir}.SopsConfigPath(), recipient)
	cfg := &config.Config{}
	cfg.Keeper.AgeKeyFile = elsewhere

	var report Report
	diagnoseSopsConfig(&report, Options{ConfigFile: filepath.Join(dir, "config.toml")}, cfg)

	if got := onlyFinding(t, report, "sops config"); got.Status != StatusOK {
		t.Errorf("status = %q, want ok: %s", got.Status, got.Detail)
	}
}

// A rule in the right place can still name the wrong people, which nothing else
// reports: init writes .sops.yaml once, so a keeper key restored or re-minted
// leaves it naming a recipient nobody holds, and the broker that loads nothing
// still reports healthy.
func TestDiagnoseSopsRecipients(t *testing.T) {
	for _, tc := range []struct {
		name string
		// "keeper" stands for the minted key's recipient; anything else is verbatim.
		rule          []string
		noKey         bool
		unreadableKey bool
		wantFailed    bool
		want          Status
		says          []string
		saysNot       []string
	}{
		{
			name: "the keeper is a recipient", rule: []string{"keeper"},
			want: StatusOK, says: []string{"1 recipient"},
		},
		{
			name: "the keeper and a backup key",
			rule: []string{"keeper", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"},
			want: StatusOK, says: []string{"2 recipient"},
		},
		{
			// Well-formed, in the right place, naming a key the keeper does not hold.
			name: "the rule has drifted off the keeper's key",
			rule: []string{"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"},
			want: StatusWarn, says: []string{"omits", "reader add"},
		},
		{
			name: "a rule listing nobody", rule: nil,
			want: StatusWarn, says: []string{"no age recipient"},
		},
		{
			// A missing key is a fault, not a privilege problem: the keeper can
			// decrypt nothing, and "re-run as root" would send root in a circle.
			name: "the key is missing", rule: []string{"keeper"}, noKey: true,
			want: StatusFailed, says: []string{"missing", "backup"},
			saysNot:    []string{"omits", "root"},
			wantFailed: true,
		},
		{
			// A key that is there and refused is the privilege problem: unchecked,
			// with root as the remedy.
			name: "the key cannot be read", rule: []string{"keeper"}, unreadableKey: true,
			want: StatusWarn, says: []string{"not checked", "root"},
			saysNot: []string{"omits"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			layout := hostlayout.Layout{ConfigDir: dir}
			keeper := mintKey(t, dir)
			rule := make([]string, 0, len(tc.rule))
			for _, recipient := range tc.rule {
				if recipient == "keeper" {
					recipient = keeper
				}
				rule = append(rule, recipient)
			}
			sopstest.WriteRule(t, layout.SopsConfigPath(), rule...)
			if tc.noKey {
				if err := os.Remove(filepath.Join(dir, "age.key")); err != nil {
					t.Fatal(err)
				}
			}
			if tc.unreadableKey {
				if os.Geteuid() == 0 {
					t.Skip("root reads through a 0000 mode, so the refusal cannot be staged")
				}
				if err := os.Chmod(filepath.Join(dir, "age.key"), 0o000); err != nil {
					t.Fatal(err)
				}
			}

			var report Report
			diagnoseSopsConfig(&report, Options{ConfigFile: filepath.Join(dir, "config.toml"), KeeperUser: "faramir-keeper"}, nil)

			finding := onlyFinding(t, report, "sops config")
			if finding.Status != tc.want {
				t.Errorf("status = %q, want %q: %s", finding.Status, tc.want, finding.Detail)
			}
			for _, want := range tc.says {
				if !strings.Contains(finding.Detail, want) {
					t.Errorf("detail does not say %q: %s", want, finding.Detail)
				}
			}
			for _, unwanted := range tc.saysNot {
				if strings.Contains(finding.Detail, unwanted) {
					t.Errorf("detail says %q, which it cannot know: %s", unwanted, finding.Detail)
				}
			}
			if report.Failed != tc.wantFailed {
				t.Errorf("report.Failed = %v, want %v: %s", report.Failed, tc.wantFailed, finding.Detail)
			}
		})
	}
}
