package doctor

import (
	"errors"
	"strings"
	"testing"

	"github.com/andornaut/faramir/internal/brokercheck"
	"github.com/andornaut/faramir/internal/config"
)

// Two ref states at once are two named findings, not an unexplained failure:
// each block accounts for the exit on its own, so their coexistence must not
// cancel the bookkeeping and send the operator hunting for a fourth fault.
func TestTwoRefStatesDoNotReadAsAnUnexplainedCheck(t *testing.T) {
	var check brokercheck.CheckReport
	check.Secrets.Patterns = []string{"/etc/faramir/secrets/*.sops.yml"}
	check.Secrets.Files = []string{"/etc/faramir/secrets/x.sops.yml"}
	check.Secrets.NotRedactable = map[string]string{"a/short": "shorter than 8 characters"}
	check.Secrets.ShadowedRefs = map[string]string{"b/dup": "x.sops.yml and y.sops.yml"}

	var report Report
	judgeBrokerCheck(&report, "faramir-broker", check, errors.New("exit status 1"))
	for _, finding := range report.Findings {
		if strings.Contains(finding.Detail, "reason not reported above") {
			t.Errorf("both causes were named and the fallback still fired: %s", finding.Detail)
		}
	}
}

// A store that has not been written yet is a warning --check exits zero over,
// so it explains nothing: a non-zero exit beside it has some other cause, and
// swallowing it exits doctor 0 on a host broker --check fails.
func TestAStoreWarningDoesNotExplainACheckFailure(t *testing.T) {
	var check brokercheck.CheckReport
	check.Secrets.Patterns = []string{"/etc/faramir/secrets/*.sops.yml"}
	check.Secrets.UnresolvedPatterns = []string{"/etc/faramir/secrets/*.sops.yml matched nothing"}

	var report Report
	judgeBrokerCheck(&report, "faramir-broker", check,
		errors.New("exit status 1: the audit log cannot be written"))
	found := false
	for _, finding := range report.Findings {
		if strings.Contains(finding.Detail, "reason not reported above") {
			found = true
			if !strings.Contains(finding.Detail, "audit log") {
				t.Errorf("the fallback does not carry the reason: %s", finding.Detail)
			}
		}
	}
	if !found {
		t.Error("a check failure beside a store warning was swallowed, and doctor would exit 0")
	}
	if !report.Failed {
		t.Error("the swallowed failure did not fail the report")
	}
}

// A problem --check names is reported by its reason under the check it belongs
// to, and beside a refused ref as much as alone.
func TestAProblemTheCheckNamesIsReportedByItsReason(t *testing.T) {
	for _, tc := range []struct {
		setting, name string
	}{
		{brokercheck.SettingSSHKey, "ssh agent"},
		{brokercheck.SettingSudoHelper, "sudo grant"},
		{brokercheck.SettingPamService, "sudo grant"},
		{brokercheck.SettingNotifier, "broker"},
		{brokercheck.SettingAuditLog, "broker"},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			var check brokercheck.CheckReport
			check.Secrets.NotRedactable = map[string]string{"a/short": "shorter than 8 characters"}
			check.Problems = []brokercheck.Problem{{Setting: tc.setting, Reason: "the reason given"}}

			var report Report
			judgeBrokerCheck(&report, "faramir-broker", check, errors.New("exit status 1"))

			named := 0
			for _, finding := range report.Findings {
				if strings.Contains(finding.Detail, "the reason given") {
					named++
					if finding.Name != tc.name || finding.Status != StatusFailed {
						t.Errorf("finding = %+v, want %s failed", finding, tc.name)
					}
				}
				if strings.Contains(finding.Detail, "reason not reported above") {
					t.Errorf("a named cause read as unexplained: %s", finding.Detail)
				}
			}
			if named != 1 {
				t.Errorf("the reason was reported %d times, want once: %+v", named, report.Findings)
			}
		})
	}
}

// The grant has a check of its own, which says more where it fails. Where that
// one passes, what the broker could not reach still has to be said.
func TestABrokenGrantIsReportedOnce(t *testing.T) {
	var probe Report
	probe.addf("sudo grant", StatusFailed, "what the broker found")
	probe.addf("managed store", StatusOK, "3 ref(s)")
	for own, want := range map[Status]int{StatusFailed: 1, StatusOK: 2} {
		var report Report
		report.addf("sudo grant", own, "what the check found")

		mergeBrokerProbe(&report, probe)

		if got := len(findings(report, "sudo grant")); got != want {
			t.Errorf("own check %v: %d sudo grant findings, want %d", own, got, want)
		}
		if len(findings(report, "managed store")) != 1 || !report.Failed {
			t.Errorf("own check %v: the rest of the probe was lost: %+v", own, report)
		}
	}
}

// An agent holding no key is what a key the broker cannot load looks like, so
// the probe is not put once --check has given the cause.
func TestTheSSHProbeIsNotPutOnceTheCheckNamedTheKey(t *testing.T) {
	run := func(probe Report) Report {
		var report Report
		for _, c := range checks {
			if c.name == "ssh agent" {
				c.run(&report, checkCtx{cfg: &config.Config{}, broker: probe})
			}
		}
		return report
	}
	var named Report
	named.addf("ssh agent", StatusFailed, "passphrase-protected")

	if got := run(named); len(got.Findings) != 0 {
		t.Errorf("findings = %+v, want none beside the cause", got.Findings)
	}
	if got := run(Report{}); len(got.Findings) != 1 {
		t.Errorf("findings = %+v, want the check's own answer", got.Findings)
	}
}
