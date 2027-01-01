package install

import (
	"errors"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/brokercheck"
	"github.com/andornaut/faramir/internal/runcmd"
)

// The probe's error is runcmd's, with `faramir run`'s stderr folded under the
// command line, so the extraction is pinned against that shape rather than a
// hand-written one.
func TestAnEscalationHeldElsewhereIsNamed(t *testing.T) {
	_, err := runcmd.Output("sh", "-c", `printf '%s\n%s\n' `+
		`'faramir run: escalation_in_progress: sudo make x is waiting to be approved. `+
		`Not run and not queued; run it again once that one has finished' `+
		`'faramir run: log_id=abc' >&2; exit 1`)
	if err == nil {
		t.Fatal("the probe did not fail, so this asserts nothing")
	}
	if got, want := escalationHeld(err), "sudo make x is waiting to be approved"; got != want {
		t.Errorf("got %q, want %q from:\n%v", got, want, err)
	}
	if got := escalationHeld(errors.New("faramir run: busy: at the limit")); got != "" {
		t.Errorf("another refusal read as a held escalation: %q", got)
	}
}

// --check prints each reason on stderr, so a failure init does not finish over
// has to carry it.
func TestWhichCheckFailuresAnInstallFinishesOver(t *testing.T) {
	checkErr := errors.New("exit status 1: the audit log cannot be written")
	patterns := []string{"/a/*.sops.yml"}
	for _, tc := range []struct {
		name   string
		report func(*brokercheck.CheckReport)
		// warns is the ref the warning names, and empty where the install fails.
		warns string
	}{
		{"a link whose file has gone", func(r *brokercheck.CheckReport) {
			r.Secrets.DegradedLinks = map[string]string{"npm/token": "not there"}
		}, "npm/token"},
		{"a link whose file has gone, and no secrets file yet", func(r *brokercheck.CheckReport) {
			r.Secrets.Patterns, r.Secrets.UnresolvedPatterns = patterns, patterns
			r.Secrets.DegradedLinks = map[string]string{"npm/token": "not there"}
		}, "npm/token"},
		{"a value too short to redact", func(r *brokercheck.CheckReport) {
			r.Secrets.NotRedactable = map[string]string{"short/pin": "shorter than 8"}
		}, "short/pin"},
		{"another cause, and no secrets file yet", func(r *brokercheck.CheckReport) {
			r.Secrets.Patterns, r.Secrets.UnresolvedPatterns = patterns, patterns
		}, ""},
		{"a managed file that did not load", func(r *brokercheck.CheckReport) {
			r.Secrets.Errors = []string{"app.sops.yml: bad mac"}
		}, ""},
		{"a socket policy problem", func(r *brokercheck.CheckReport) {
			r.Policy = []string{"[keeper] allowed_user names the wrong account"}
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report brokercheck.CheckReport
			tc.report(&report)
			run := &runner{}

			err := run.judgeFailedCheck(report, checkErr)

			if tc.warns == "" {
				if !errors.Is(err, checkErr) {
					t.Errorf("err = %v, want the reason --check gave", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("the install stopped: %v", err)
			}
			if warned := strings.Join(run.report.Warnings, "\n"); !strings.Contains(warned, tc.warns) {
				t.Errorf("warnings = %q, want %s named", warned, tc.warns)
			}
		})
	}
}
